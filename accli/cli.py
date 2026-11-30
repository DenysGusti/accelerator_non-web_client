import glob
import importlib.util
import os
import re
import sys
import time
import warnings
import hashlib
import json
import hf_xet
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

import requests
import typer
from typing import List

from accli.AcceleratorTerminalCliProjectService import AcceleratorTerminalCliProjectService, AccAPIError
from accli.CsvRegionalTimeseriesValidator import CsvRegionalTimeseriesValidator
from accli.log_timeline import build_timeline
from accli import job_views
from accli.token import save_token_details, get_token, get_server_url, set_project_slug, get_project_slug, get_db_path, exchange_refresh_token, get_access_token
from rich import print
from rich.text import Text
from rich.progress import Progress, TextColumn, BarColumn, TaskProgressColumn, TimeElapsedColumn
from typing_extensions import Annotated

from ._version import VERSION
from . import mount_downloader
from . import xet_cache
from . import internal_certs
from .file_filter import UploadNotConfirmed, confirm_version_control, iter_selected_files
from .version_checker import check_for_updates, get_upgrade_instruction

warnings.filterwarnings('ignore')

ACCLI_DEBUG = os.environ.get('ACCLI_DEBUG', False)

AGENT_HELP = (
    "[bold]AI agents and scripts:[/bold]\n\n"
    "Some steps need a person: installing the IIASA storage certificate (needed for mounts, and for "
    "downloads on the IIASA network) and the one-time Windows mount setup. accli only opens a password "
    "or administrator dialog when a person can answer it.\n\n"
    "[bold]Exit code 3[/bold] means a person must act. The command printed a message starting with "
    "'ACTION REQUIRED:'. Do not retry. Show that message to the user and ask them to run the command it "
    "names (usually 'accli cert install') in their own terminal, then retry. Exit code 1 means any other error.\n\n"
    "If your tool runs commands in a terminal, set [bold]ACCLI_NO_PROMPT=1[/bold], so accli stops with "
    "exit code 3 instead of waiting on a dialog that nobody sees.\n\n"
    "Check in advance with 'accli cert status --json' (fields: action_required, fix_command). "
    "Uploads (local path -> acc://) never need the certificate."
)

AGENT_COMMAND_NOTE = (
    "[bold]AI agents and scripts:[/bold] exit code 3 means a person must act (usually run "
    "'accli cert install'); show the printed 'ACTION REQUIRED:' message to the user instead of retrying. "
    "Set ACCLI_NO_PROMPT=1 if your tool runs commands in a terminal. See 'accli --help'."
)

app = typer.Typer(
    add_completion=False,
    pretty_exceptions_show_locals=False,
    context_settings={"help_option_names": ["-h", "--help"]},
    epilog=AGENT_HELP,
)


@app.callback(invoke_without_command=True)
def main_callback(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option("--version", "-v", help="Show the version and exit.")
    ] = False,
    help: Annotated[
        bool,
        typer.Option("--help", "-h", help="Show this message and exit.")
    ] = False,
):
    # Point this process at the certificate bundle that includes IIASA's internal storage
    # certificate. No prompts here; commands that transfer data call require_storage_cert().
    if sys.platform.startswith("linux"):
        try:
            internal_certs.apply_cert_bundle()
        except Exception as e:
            print(f"[yellow]Warning: Could not set up the IIASA storage certificate: {e}[/yellow]")

    update_avail, latest = check_for_updates()
    if update_avail:
        instruction = get_upgrade_instruction()
        print(f"[bold yellow]🔔 Update available: accli {latest} (current: {VERSION})[/bold yellow]")
        print(f"[yellow]{instruction}[/yellow]\n")

    if version:
        print(f"[bold cyan]accli version: {VERSION}[/bold cyan]")
        raise typer.Exit()

    if help or ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        raise typer.Exit()


def print_cert_action_required(reason: str, command: str = "accli cert install"):
    """Explain, in plain text for people and AI agents alike, that a person has to act."""
    typer.echo(
        "ACTION REQUIRED: a person must install the IIASA storage certificate.\n"
        f"{reason}\n"
        f"The certificate for {internal_certs.current_cert().host} is not trusted on this computer yet. Installing it\n"
        "needs administrator approval, which cannot be given here (no interactive terminal).\n"
        "Ask the user to run this once in their own terminal, then retry:\n"
        f"    {command}\n"
        "Uploads (local path -> acc://) do not need the certificate.",
        err=True,
    )


MOUNT_CERT_REASON = (
    "A mount keeps running when this computer moves onto the IIASA network, "
    "so mounting always needs the IIASA storage certificate."
)


def refresh_storage_cert_if_due(server_url: str = None):
    """Once a day, get the current storage certificate from the server and save it.

    Returns the server's network answer when it was asked (dict, or None if it could not
    be reached), else internal_certs._ASK_SERVER so callers know to ask when they need it.
    """
    if not server_url or not internal_certs.server_check_due():
        return internal_certs._ASK_SERVER
    network, warning = internal_certs.refresh_from_server(server_url, get_access_token())
    if warning:
        print(f"[yellow]Warning: {warning}[/yellow]")
    return network


def require_storage_cert(server_url: str = None, always: bool = False):
    """Stop unless IIASA's internal storage certificate is trusted where it is needed.

    On the IIASA network, downloads go directly to the storage server, which uses this
    certificate. The server tells accli whether this computer counts as internal; outside
    the IIASA network nothing is required. With always=True (mounts, which can outlive a
    network change) the certificate is required on any network.

    When a person can answer a prompt, accli installs the certificate; otherwise (AI agents,
    scripts) it stops with exit code 3 and says what to do.

    Once a day, accli also asks the server for the current certificate, so a new storage
    certificate is picked up without an accli release.
    """
    server_url = server_url or get_server_url()
    network = refresh_storage_cert_if_due(server_url)

    try:
        if internal_certs.ensure_trusted(install=False):
            return
    except Exception as e:
        print(f"[bold red]ERROR: Could not set up the IIASA storage certificate: {e}[/bold red]")
        raise typer.Exit(1)

    if always:
        reason = MOUNT_CERT_REASON
    else:
        if not server_url:
            return  # not logged in; the command itself reports that
        needed, reason = internal_certs.cert_needed(server_url, get_access_token(), network)
        if not needed:
            return

    if not internal_certs.can_prompt():
        print_cert_action_required(reason)
        raise typer.Exit(internal_certs.EXIT_NEEDS_PERSON)

    try:
        print(f"[yellow]{reason}[/yellow]")
        print(f"[yellow]The IIASA storage certificate ({internal_certs.current_cert().host}) must be installed for data transfer.[/yellow]")
        if sys.platform == "win32":
            print("[yellow]Approve the Windows administrator prompt to install it.[/yellow]")
        elif sys.platform == "darwin":
            print("[yellow]Enter your Mac password in the dialog to install it.[/yellow]")
        trusted = internal_certs.ensure_trusted(install=True)
    except Exception as e:
        print(f"[bold red]ERROR: Could not set up the IIASA storage certificate: {e}[/bold red]")
        raise typer.Exit(1)

    if not trusted:
        print("[bold red]ERROR: The IIASA storage certificate was not installed, so data cannot be transferred.[/bold red]")
        print("[yellow]Run the command again and approve the prompt, or ask your IT administrator to install it.[/yellow]")
        raise typer.Exit(1)
    print("[bold green][OK] IIASA storage certificate installed.[/bold green]")


def get_size(path):
    size = 0

    for file in glob.iglob(f"{path}/**/*.*", recursive=True):
        size += os.path.getsize(file)

    return size


@contextmanager
def pushd(new_dir):
    """Temporarily change the working directory."""
    prev_dir = os.getcwd()
    os.chdir(new_dir)
    try:
        yield
    finally:
        os.chdir(prev_dir)


@app.command()
def about():
    """Display information about Accelerator CLI and current version."""
    print("[bold cyan]This is a terminal client for Accelerator: https://accelerator.iiasa.ac.at[/bold cyan]")
    print("[bold cyan]Feature requests & suggestions: https://github.com/iiasa/accli/issues[/bold cyan]")
    print("[bold cyan]License: The MIT License (MIT)[/bold cyan]")
    print(f"[bold cyan]Version: {VERSION}[/bold cyan]")


@app.command()
def gui():
    """Launch the Accelerator Graphical User Interface (GUI)."""
    try:
        from accli.gui import main as gui_main
        gui_main()
    except Exception as e:
        print(f"[bold red]Failed to start GUI: {e}[/bold red]")


@app.command()
def login(
        server: Annotated[
            str, typer.Option(..., '-s', help="Accelerator server url.")] = "https://accelerator.iiasa.ac.at",
        webcli: Annotated[str, typer.Option(..., '-c',
                                            help="Accelerator web client for authorization.")] = "https://accelerator.iiasa.ac.at"
):
    """Authenticate with the Accelerator server using device authorization."""
    print(
        f"[bold cyan]Welcome to Accelerator Terminal Client.[/bold cyan]\n"
        f"[bold cyan]Powered by IIASA[/bold cyan]\n"
    )

    print(f"[italic]Get authorization code on following web url: [cyan]{webcli}/acli-auth-code[/cyan][/italic] \n")

    device_authorization_code = typer.prompt("Enter the authorization code?")

    token_response = requests.post(
        f"{server}/api/v1/oauth/device/token/",
        json={"device_authorization_code": device_authorization_code},
        verify=(not ACCLI_DEBUG)
    )

    print("")

    if token_response.status_code == 400:
        print(f"[bold red]ERROR: {token_response.json().get('detail')}[/bold red]")
        raise typer.Exit(1)

    save_token_details(token_response.json(), server, webcli)

    print("[bold green]Successfully logged in.[/bold green]:rocket: :rocket:")


# Upload functionality is now integrated into the unified 'copy' command.


@app.command()
def validate(
        project_slug: Annotated[str, typer.Argument(help="Unique Accelerator project slug.")],
        template_slug: Annotated[str, typer.Argument(help="Unique project template slug")],
        filepath: Annotated[str, typer.Argument(help="Path of the file to validate")],
        server: Annotated[
            str, typer.Option(..., '-s', help="Accelerator server url.")] = "https://accelerator.iiasa.ac.at",
):
    """Validate regional timeseries CSV data against project templates."""
    term_cli_project_service = AcceleratorTerminalCliProjectService(
        user_token="",
        server_url=server,
        verify_cert=(not ACCLI_DEBUG)
    )

    validate = CsvRegionalTimeseriesValidator(
        project_slug=project_slug,
        dataset_template_slug=template_slug,
        input_filepath=filepath,
        project_service=term_cli_project_service,
    )

    validate()


@app.command()
def dispatch(
        project_slug: Annotated[str, typer.Argument(help="Unique Accelerator project slug.")],
        root_task_variable: Annotated[str, typer.Argument(help="Root task variable in workflow_file.")],
        workflow_filename: Annotated[str, typer.Option(..., '-f', help="Python workflow filepath.")] = "wkube.py",
        yes: Annotated[bool, typer.Option(
            "--yes", "-y",
            help="Upload version-control folders (.git, .svn, ...) in the job folder without asking.",
        )] = False,
):
    """Dispatch and submit computational workflow tasks to Accelerator."""
    from . import AcceleratorTaskDispatcher
    AcceleratorTaskDispatcher.UPLOAD_VERSION_CONTROL = yes
    set_project_slug(project_slug)
    server_url = get_server_url()
    # Exchange the refresh token for a short-lived access token
    _, access_token, _ = exchange_refresh_token(project_slug)

    term_cli_project_service = AcceleratorTerminalCliProjectService(
        user_token=access_token,
        server_url=server_url,
        verify_cert=(not ACCLI_DEBUG)
    )

    #  Resolve the workflow file path properly
    if os.path.isabs(workflow_filename):
        workflow_filepath = workflow_filename
    else:
        workflow_filepath = os.path.abspath(os.path.join(os.getcwd(), workflow_filename))

    if not os.path.isfile(workflow_filepath):
        raise FileNotFoundError(f"Workflow file not found: {workflow_filepath}")

    workflow_dir = os.path.dirname(workflow_filepath)

    #  Temporarily switch to the workflow file's directory
    with pushd(workflow_dir):
        #  Import the module dynamically
        spec = importlib.util.spec_from_file_location("workflow", workflow_filepath)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        job_to_dispatch = getattr(module, root_task_variable, None)

        if not job_to_dispatch:
            raise ValueError(f"No root task variable found with name '{root_task_variable}' in {workflow_filepath}")

        print(job_to_dispatch.description)

        root_job_id = term_cli_project_service.dispatch(
            project_slug,
            job_to_dispatch.description
        )

    print(f"Dispatched root job #ID: {root_job_id}")


LOG_POLL_SECONDS = 5


@app.command()
def logs(
        project_slug: Annotated[str, typer.Argument(help="Unique Accelerator project slug.")],
        job_id: Annotated[int, typer.Argument(help="Job ID.")],
        follow: Annotated[
            bool, typer.Option(..., '--follow', '-f', help="Keep printing new lines until the job finishes.")] = False,
        source: Annotated[
            List[str], typer.Option(..., '--source', help="Only show this source, e.g. wkube, celery or podevents. Repeatable.")] = None,
        attempt: Annotated[int, typer.Option(..., '--attempt', help="Job attempt. Defaults to the latest.")] = None,
        whole: Annotated[
            bool, typer.Option(..., '--all', help="Print the whole log instead of only the latest part.")] = False,
        show_time: Annotated[bool, typer.Option('--time/--no-time', help="Show the time of each line.")] = True,
):
    """Print a job's merged log: executor output, scheduler output and cluster events."""
    service = _cli_service_for(project_slug)
    sources = ",".join(source) if source else None
    limit = 100 if whole else None

    def fetch(**cursor):
        manifest = service.get_job_logs(project_slug, job_id, sources=sources, attempt=attempt, limit=limit, **cursor)
        chunks = [dict(c, text=service.get_log_chunk_text(c["url"])) for c in manifest["chunks"]]
        return manifest, chunks

    manifest, chunks = fetch()
    events = list(manifest["events"])
    if whole:
        while manifest["has_more_before"]:
            older, older_chunks = fetch(before=manifest["before"])
            chunks = older_chunks + chunks
            events = older["events"] + events
            manifest = dict(manifest, has_more_before=older["has_more_before"], before=older["before"])

    printed = set()

    def print_new(final):
        for line in build_timeline(chunks, events):
            # Hold back a line that is still being written, so it isn't printed cut off.
            if line.key in printed or (line.partial and not final):
                continue
            printed.add(line.key)
            prefix = ""
            if show_time:
                prefix = datetime.fromtimestamp(line.time / 1000).strftime("%H:%M:%S.%f")[:-3] + " "
            typer.echo(f"{prefix}{line.source:<9} {line.text}")

    after = manifest["after"]
    completed = manifest["job_completed"]
    print_new(final=completed or not follow)

    while follow and not completed and after:
        time.sleep(LOG_POLL_SECONDS)
        manifest, new_chunks = fetch(after=after)
        chunks += new_chunks
        events += manifest["events"]
        after = manifest["after"]
        completed = manifest["job_completed"]
        print_new(final=completed)


def _cli_service_for(project_slug):
    """Check the project exists and is accessible (as `mount` does), then return a CLI service for it."""
    server_url = get_server_url()
    validate_project_slug(server_url, project_slug)
    # The token from validation is cached in memory, so this exchange makes no extra request.
    _, access_token, _ = exchange_refresh_token(project_slug)
    return AcceleratorTerminalCliProjectService(
        user_token=access_token,
        server_url=server_url,
        verify_cert=(not ACCLI_DEBUG)
    )


def _api_error_detail(err):
    try:
        return json.loads(err.response.data).get("detail") or str(err)
    except Exception:
        return str(err)


@app.command()
def jobs(
        project_slug: Annotated[str, typer.Argument(help="Unique Accelerator project slug.")],
        status: Annotated[
            List[str], typer.Option(
                ..., '--status', '-s',
                help=(
                    "Only jobs whose graph has this status: processing (or active), error (or failed), done. "
                    "A standalone job counts by its own status. Repeatable or comma separated."
                ))] = None,
        limit: Annotated[
            int, typer.Option(..., '--limit', '-n', min=1, max=200, help="How many jobs to show, up to 200.")] = 10,
        as_json: Annotated[bool, typer.Option(..., '--json', help="Print the raw JSON.")] = False,
):
    """List root jobs (newest first) with their type and status.

    TYPE is standalone, children, callback or children+callback. GRAPH is the status
    of everything below the root job, and what --status filters on. See a job's
    status and everything it holds with `accli job <project> <job>`. Restart a job
    with `accli job restart <project> <job>`.
    """
    service = _cli_service_for(project_slug)
    status_filter = ",".join(t.strip() for s in (status or []) for t in s.split(",") if t.strip()) or None

    try:
        page = service.list_root_jobs(project_slug, limit=limit, status=status_filter)
    except AccAPIError as err:
        print(f"[bold red]ERROR: {_api_error_detail(err)}[/bold red]")
        raise typer.Exit(1)
    results, count = page["results"], page["count"]

    if as_json:
        typer.echo(json.dumps(dict(count=count, results=results), indent=2, default=str))
        return

    if not results:
        print("No jobs found.")
        return

    print(job_views.root_jobs_table(results))
    if count > len(results):
        print(f"[dim]Showing {len(results)} of {count} jobs. Use -n to see more.[/dim]")


class JobDefaultGroup(typer.core.TyperGroup):
    """Keep `accli job <project> <job>` as the show command."""

    def parse_args(self, ctx, args):
        if not args or (args[0] not in self.commands and not args[0].startswith("-")):
            args = ["show", *args]
        return super().parse_args(ctx, args)


job_app = typer.Typer(
    cls=JobDefaultGroup,
    help="Show or restart a job. `accli job <project> <job>` shows the job.",
    no_args_is_help=False,
    add_completion=False,
    pretty_exceptions_show_locals=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)
app.add_typer(job_app, name="job")


@job_app.command("show")
def job_show(
        project_slug: Annotated[str, typer.Argument(help="Unique Accelerator project slug.")],
        job_id: Annotated[int, typer.Argument(help="Job ID: a single job, or one holding children and callbacks.")],
        as_json: Annotated[bool, typer.Option(..., '--json', help="Print the raw JSON.")] = False,
):
    """Show a job's status and details. For a job holding children or callbacks, Graph status
    covers the jobs below it, the same as GRAPH in `accli jobs`, and each one is listed.

    See a job's output with `accli logs <project> <job>`. Restart it with
    `accli job restart <project> <job>`.
    """
    service = _cli_service_for(project_slug)
    try:
        job_graph = service.get_job_graph(project_slug, job_id)
    except AccAPIError as err:
        print(f"[bold red]ERROR: {_api_error_detail(err)}[/bold red]")
        raise typer.Exit(1)

    if as_json:
        typer.echo(json.dumps(job_graph, indent=2, default=str))
        return

    title, details = job_views.job_details(job_graph, job_id, project_slug)
    print(title)
    print(details)
    if len(job_views.subtree(job_graph, job_id)) > 1:
        print()
        print(Text(f"Jobs in #{job_id}", style="bold"))
        print(job_views.jobs_table(job_graph, job_id))


@job_app.command("restart")
def job_restart(
        project_slug: Annotated[str, typer.Argument(help="Unique Accelerator project slug.")],
        job_id: Annotated[int, typer.Argument(help="Job ID. A root job or a child job.")],
        rebuild: Annotated[
            bool, typer.Option("--rebuild", help="Build the container image again before the job starts.")] = False,
):
    """Restart a job that is done or failed.

    The job can be a root job or a child job. The command fails if that job, a parent,
    or a descendant is still processing.
    """
    service = _cli_service_for(project_slug)
    try:
        service.restart_job(project_slug, job_id, rebuild_container_image=rebuild)
    except AccAPIError as err:
        print(f"[bold red]ERROR: {_api_error_detail(err)}[/bold red]")
        raise typer.Exit(1)
    print(f"Restarted job #ID: {job_id}")


def compute_sha256(filepath: str) -> str:
    """Helper to compute the SHA-256 hash of a file locally."""
    h = hashlib.sha256()
    with open(filepath, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()




@app.command(epilog=AGENT_COMMAND_NOTE)
def copy(
        source: Annotated[str, typer.Argument(help="Source path (local path or remote acc://...)")],
        destination: Annotated[str, typer.Argument(help="Destination path (local path or remote acc://...)")],
        token_pass: Annotated[str, typer.Option(..., "-t", help="Optional authorization token pass.")] = "",
        include: Annotated[str, typer.Option(
            "--include",
            help="Uploads only: comma-separated wildcard patterns of files to upload, e.g. 'Dockerfile, *.py'. "
                 "Wins over --exclude. Same rules as include in wkube.py.",
        )] = None,
        exclude: Annotated[str, typer.Option(
            "--exclude",
            help="Uploads only: comma-separated wildcard patterns of files and folders to leave out, "
                 "e.g. '.git, .venv, __pycache__, *.pyc'. Same rules as exclude in wkube.py.",
        )] = None,
        yes: Annotated[bool, typer.Option(
            "--yes", "-y",
            help="Upload version-control folders (.git, .svn, ...) in the folder without asking.",
        )] = False,
):
    """
    Copy files between local filesystems and Accelerator project spaces using hf-xet.

    At least one of the paths must be a remote path starting with 'acc://'.

    When uploading a folder, --include and --exclude choose which files to upload. Patterns are matched against file and folder names and paths inside the folder, so '.git' leaves out the whole .git folder; a file matching --include is uploaded even if it matches --exclude; with only --include, nothing else is uploaded.

    Downloads (acc:// -> local path) on the IIASA network need the IIASA storage certificate; uploads never do.
    """
    is_src_remote = source.startswith("acc://")
    is_dest_remote = destination.startswith("acc://")

    if not is_src_remote and not is_dest_remote:
        print("[bold red]ERROR: Either source or destination must start with acc://[/bold red]")
        raise typer.Exit(1)
    if is_src_remote and is_dest_remote:
        print("[bold red]ERROR: Remote-to-remote copy is not supported. One path must be local.[/bold red]")
        raise typer.Exit(1)
    if is_src_remote and (include or exclude):
        print("[bold red]ERROR: --include and --exclude only work when uploading (local path -> acc://).[/bold red]")
        raise typer.Exit(1)

    # Downloads may go directly to IIASA's internal storage; uploads always go through the server.
    if is_src_remote:
        require_storage_cert()

    # Resolve project_slug from the remote path
    remote_path_str = source if is_src_remote else destination
    parsed = remote_path_str[len("acc://"):]
    if "/" in parsed:
        project_slug, remote_subpath = parsed.split("/", 1)
    else:
        project_slug = parsed
        remote_subpath = ""

    server_url = get_server_url()
    cas_token, access_token, expires_at = exchange_refresh_token(project_slug)

    # Use accli's own per-server Xet cache (the one `mount start` uses), so `accli cache clear`
    # never touches other Hugging Face tools. hf-xet reads this when a session is created.
    xet_dir = xet_cache.xet_cache_dir(server_url)
    xet_dir.mkdir(parents=True, exist_ok=True)
    os.environ["HF_XET_CACHE"] = str(xet_dir)

    # A stale cache only matters for uploads: stop if the server's storage was cleaned up
    # since this machine last cleared its cache.
    if is_dest_remote:
        xet_cache.check_gc_id(server_url, access_token)

    term_cli_project_service = AcceleratorTerminalCliProjectService(
        user_token=access_token,
        server_url=server_url,
        verify_cert=(not ACCLI_DEBUG),
    )

    if is_src_remote:
        # Download flow: acc://[project_slug]/[remote_prefix] -> local destination
        source_parsed = source[len("acc://"):]
        if "/" in source_parsed:
            _, remote_prefix = source_parsed.split("/", 1)
        else:
            remote_prefix = ""

        cas_endpoint = f"{server_url.rstrip('/')}/api/xet-cas"

        print(f"[cyan]Enumerating remote files for prefix [white]{source_parsed}[/white]...[/cyan]")
        filenames: List[str] = term_cli_project_service.enumerate_files_by_prefix(source_parsed, token_pass=token_pass)

        if not filenames:
            print("[bold yellow]No files found matching the remote prefix.[/bold yellow]")
            raise typer.Exit(0)

        dest_path = Path(destination).expanduser().resolve()
        is_dest_dir = (
            dest_path.is_dir()
            or destination.endswith("/")
            or destination.endswith(os.sep)
            or len(filenames) > 1
        )

        if is_dest_dir:
            dest_path.mkdir(parents=True, exist_ok=True)
        else:
            dest_path.parent.mkdir(parents=True, exist_ok=True)

        files_to_download = []
        for filename in filenames:
            # Filename returned usually starts with project_slug/
            if filename.startswith(f"{project_slug}/"):
                rel_filename = filename[len(project_slug):]
            elif filename.startswith(project_slug):
                rel_filename = filename[len(project_slug):]
            else:
                rel_filename = filename

            if not rel_filename.startswith("/"):
                rel_filename = "/" + rel_filename

            print(f"[dim]Resolving metadata for {filename}...[/dim]")
            stat = term_cli_project_service.get_file_stat(project_slug, rel_filename)
            if not stat:
                print(f"[yellow]Warning: Could not get metadata for {filename}, skipping.[/yellow]")
                continue

            merkle_hash = stat.get("merkle_hash")
            file_size = stat.get("size")
            if not merkle_hash or file_size is None:
                print(f"[yellow]Warning: Missing merkle hash or size for {filename}, skipping.[/yellow]")
                continue

            if is_dest_dir:
                # Determine local subpath under destination
                if remote_prefix:
                    prefix_to_strip = f"{project_slug}/{remote_prefix}"
                    if filename.startswith(prefix_to_strip):
                        rel_subpath = filename[len(prefix_to_strip):].lstrip("/")
                    else:
                        rel_subpath = filename[len(project_slug):].lstrip("/")
                else:
                    rel_subpath = filename[len(project_slug):].lstrip("/")

                local_dest = dest_path / rel_subpath
            else:
                local_dest = dest_path

            local_dest.parent.mkdir(parents=True, exist_ok=True)

            files_to_download.append(
                (str(local_dest.resolve()), merkle_hash, file_size)
            )

        if not files_to_download:
            print("[bold red]ERROR: No valid files identified for download.[/bold red]")
            raise typer.Exit(1)

        MAX_FILES_PER_BATCH = 100
        MAX_BYTES_PER_BATCH = 10 * 1024 * 1024 * 1024 # 10 GB
        
        batches = []
        current_batch = []
        current_batch_size = 0
        
        for item in files_to_download:
            size = item[2]
            if size >= MAX_BYTES_PER_BATCH and not current_batch:
                batches.append([item])
                continue
                
            if len(current_batch) >= MAX_FILES_PER_BATCH or current_batch_size + size > MAX_BYTES_PER_BATCH:
                batches.append(current_batch)
                current_batch = []
                current_batch_size = 0
                
            current_batch.append(item)
            current_batch_size += size
            
        if current_batch:
            batches.append(current_batch)

        print(f"[bold cyan]Downloading {len(files_to_download)} files in {len(batches)} batches using hf-xet...[/bold cyan]")
        
        refresh_url = f"{server_url.rstrip('/')}/api/v1/oauth/device/cas-token/"
        refresh_headers = {"Authorization": f"Bearer {cas_token}"}
        
        import sys
        columns = [
            TextColumn("[progress.description]{task.description}"),
            TaskProgressColumn(),
            TimeElapsedColumn(),
        ]
        if sys.stdout.isatty():
            columns.insert(1, BarColumn())
            
        with Progress(*columns) as progress:
            total_size = sum(item[2] for item in files_to_download)
            overall_task = progress.add_task("[green]Total Download Progress...", total=total_size)
            
            completed_in_previous_batches = 0
            
            session = hf_xet.XetSession()
            for batch_index, batch_items in enumerate(batches, 1):
                progress.print(f"[cyan]Processing batch {batch_index}/{len(batches)}...[/cyan]")
                
                # capture current completed_in_previous_batches in a local scope to avoid late binding issues
                file_tasks = {}
                
                def make_progress_handler(base_completed):
                    def on_progress(group_report, item_reports):
                        progress.update(overall_task, completed=base_completed + group_report.total_bytes_completed)
                        for item_id, item in item_reports.items():
                            if item_id not in file_tasks:
                                file_tasks[item_id] = progress.add_task(f"[blue]{item.item_name}", total=item.total_bytes)
                            
                            progress.update(file_tasks[item_id], completed=item.bytes_completed)
                            
                            # Hide completed tasks to keep the UI clean when downloading thousands of files
                            if item.bytes_completed >= item.total_bytes:
                                progress.update(file_tasks[item_id], visible=False)
                    return on_progress
                    
                try:
                    with session.new_file_download_group(
                        endpoint=cas_endpoint,
                        token=cas_token,
                        token_expiry_unix_secs=expires_at,
                        token_refresh_url=refresh_url,
                        token_refresh_headers=refresh_headers,
                        progress_callback=make_progress_handler(completed_in_previous_batches),
                        progress_interval_ms=500,
                    ) as group:
                        for dest_path, hash_val, size_val in batch_items:
                            info = hf_xet.XetFileInfo(hash_val, size_val)
                            group.start_download_file(info, dest_path)
                            
                    batch_size = sum(item[2] for item in batch_items)
                    completed_in_previous_batches += batch_size
                    progress.update(overall_task, completed=completed_in_previous_batches)
                    progress.print(f"[bold green][OK] Batch {batch_index} completed successfully![/bold green]")
                except Exception as e:
                    progress.print(f"[bold red]ERROR: Download failed for batch {batch_index}: {e}[/bold red]")
                    raise typer.Exit(1)

        print("[bold green][OK] Download completed successfully![/bold green]")

    else:
        # Upload flow: local source -> acc://[project_slug]/[remote_path]
        dest_parsed = destination[len("acc://"):]
        if "/" in dest_parsed:
            project_slug, remote_path = dest_parsed.split("/", 1)
        else:
            project_slug = dest_parsed
            remote_path = ""

        cas_endpoint = f"{server_url.rstrip('/')}/api/xet-cas"
        register_url = f"{server_url.rstrip('/')}/api/xet-cas/v1/cas/bulk-register"

        local_src_path = Path(source).expanduser().resolve()
        if not local_src_path.exists():
            print(f"[bold red]ERROR: Local source path does not exist: {source}[/bold red]")
            raise typer.Exit(1)

        # Collect local files and map to remote filenames
        local_paths = []
        remote_filenames = []
        folder_files = []  # (path inside the folder, bytes), for the version-control check

        if local_src_path.is_dir():
            # Recursively find the files that --include/--exclude keep (all files without them)
            for local_file, rel_subpath in iter_selected_files(local_src_path, include, exclude):
                # Remote filename should be relative under project_slug ('/'-separated on every OS)
                if remote_path:
                    remote_name = f"{remote_path.rstrip('/')}/{rel_subpath}"
                else:
                    remote_name = rel_subpath

                local_paths.append(Path(local_file))
                remote_filenames.append(remote_name)
                folder_files.append((rel_subpath, Path(local_file).stat().st_size))

            # Version-control folders are only uploaded on purpose (asks, or stops without a terminal).
            from .AcceleratorTaskDispatcher import _format_bytes
            try:
                confirm_version_control(
                    folder_files, yes, 'add them to --exclude, for example --exclude ".git"', _format_bytes,
                )
            except UploadNotConfirmed as e:
                typer.echo(str(e), err=True)
                raise typer.Exit(1)
        elif include or exclude:
            print("[bold red]ERROR: --include and --exclude only work when uploading a folder.[/bold red]")
            raise typer.Exit(1)
        else:
            # Single file
            if remote_path.endswith("/") or not remote_path:
                remote_name = f"{remote_path.rstrip('/')}/{local_src_path.name}".lstrip("/")
            else:
                remote_name = remote_path
                
            local_paths.append(local_src_path)
            remote_filenames.append(remote_name)

        if not local_paths:
            print("[bold yellow]No files to upload.[/bold yellow]")
            raise typer.Exit(0)

        MAX_FILES_PER_BATCH = 100
        MAX_BYTES_PER_BATCH = 10 * 1024 * 1024 * 1024 # 10 GB
        
        batches = []
        current_batch_paths = []
        current_batch_remote = []
        current_batch_size = 0
        
        for local_p, remote_n in zip(local_paths, remote_filenames):
            size = local_p.stat().st_size
            if size >= MAX_BYTES_PER_BATCH and not current_batch_paths:
                batches.append(([local_p], [remote_n]))
                continue
                
            if len(current_batch_paths) >= MAX_FILES_PER_BATCH or current_batch_size + size > MAX_BYTES_PER_BATCH:
                batches.append((current_batch_paths, current_batch_remote))
                current_batch_paths = []
                current_batch_remote = []
                current_batch_size = 0
                
            current_batch_paths.append(local_p)
            current_batch_remote.append(remote_n)
            current_batch_size += size
            
        if current_batch_paths:
            batches.append((current_batch_paths, current_batch_remote))

        print(f"[bold cyan]Uploading {len(local_paths)} files in {len(batches)} batches using hf-xet...[/bold cyan]")
        
        refresh_url = f"{server_url.rstrip('/')}/api/v1/oauth/device/cas-token/"
        refresh_headers = {"Authorization": f"Bearer {cas_token}"}
        
        import sys
        columns = [
            TextColumn("[progress.description]{task.description}"),
            TaskProgressColumn(),
            TimeElapsedColumn(),
        ]
        if sys.stdout.isatty():
            columns.insert(1, BarColumn())
            
        with Progress(*columns) as progress:
            total_size = sum(p.stat().st_size for p in local_paths)
            overall_task = progress.add_task("[green]Total Upload Progress...", total=total_size)
            
            completed_in_previous_batches = 0
            
            session = hf_xet.XetSession()
            upload_marker = xet_cache.CacheInUse().__enter__()
            for batch_index, (b_paths, b_remotes) in enumerate(batches, 1):
                progress.print(f"[cyan]Processing batch {batch_index}/{len(batches)}...[/cyan]")
                
                file_tasks = {}
                
                def make_progress_handler(base_completed):
                    def on_progress(group_report, item_reports):
                        progress.update(overall_task, completed=base_completed + group_report.total_bytes_completed)
                        for item_id, item in item_reports.items():
                            if item_id not in file_tasks:
                                file_tasks[item_id] = progress.add_task(f"[blue]{item.item_name}", total=item.total_bytes)
                            
                            progress.update(file_tasks[item_id], completed=item.bytes_completed)
                            
                            # Hide completed tasks to keep the UI clean
                            if item.bytes_completed >= item.total_bytes:
                                progress.update(file_tasks[item_id], visible=False)
                    return on_progress
                    
                try:
                    with session.new_upload_commit(
                        endpoint=cas_endpoint,
                        token=cas_token,
                        token_expiry_unix_secs=expires_at,
                        token_refresh_url=refresh_url,
                        token_refresh_headers=refresh_headers,
                        progress_callback=make_progress_handler(completed_in_previous_batches),
                        progress_interval_ms=500,
                    ) as commit:
                        handles = []
                        for p in b_paths:
                            sha = compute_sha256(str(p))
                            h = commit.start_upload_file(str(p), sha256=sha)
                            handles.append((p, sha, h))
                        
                    upload_results = [(p, sha, h.result()) for p, sha, h in handles]
                except Exception as e:
                    progress.print(f"[bold red]ERROR: Upload failed for batch {batch_index}: {e}[/bold red]")
                    if xet_cache.is_shard_rejection(e):
                        progress.print(xet_cache.SHARD_REJECTED_HINT)
                    raise typer.Exit(1)

                progress.print("[cyan]Computing SHA-256 hashes and registering metadata for batch...[/cyan]")
                registration_items = []
                for local_path, remote_filename, (p, sha256_hash, upload_info) in zip(b_paths, b_remotes, upload_results):
                    registration_items.append({
                        "filename": f"{project_slug}/{remote_filename}",
                        "merkle_hash": upload_info.xet_info.hash,
                        "sha256": sha256_hash,
                        "file_size": upload_info.xet_info.file_size,
                        "content_type": "application/octet-stream"
                    })

                headers = {
                    "Content-Type": "application/json",
                    "X-Project-Slug": project_slug,
                    "Authorization": f"Bearer {cas_token}"
                }

                try:
                    response = requests.post(
                        register_url,
                        json={"items": registration_items},
                        headers=headers,
                        verify=(not ACCLI_DEBUG)
                    )
                    response.raise_for_status()
                    
                    batch_size = sum(p.stat().st_size for p in b_paths)
                    completed_in_previous_batches += batch_size
                    progress.update(overall_task, completed=completed_in_previous_batches)
                    
                    progress.print(f"[bold green][OK] Batch {batch_index} registered successfully![/bold green]")
                except requests.exceptions.HTTPError as e:
                    detail = None
                    try:
                        detail = e.response.json().get("detail")
                    except Exception:
                        pass
                    if detail:
                        progress.print(f"[bold red]ERROR: Bulk metadata registration failed for batch {batch_index}: {detail}[/bold red]")
                    else:
                        progress.print(f"[bold red]ERROR: Bulk metadata registration failed for batch {batch_index}: {e}[/bold red]")
                    raise typer.Exit(1)
                except Exception as e:
                    progress.print(f"[bold red]ERROR: Bulk metadata registration failed for batch {batch_index}: {e}[/bold red]")
                    raise typer.Exit(1)
            upload_marker.__exit__(None, None, None)

        print("[bold green][OK] Upload completed successfully![/bold green]")


@app.command("size")
def size_command(
        folder: Annotated[Path, typer.Argument(help="Local folder to measure.")],
        include: Annotated[str, typer.Option(
            "--include", help="Comma-separated wildcard patterns of files to count. Same rules as accli copy and wkube.py.",
        )] = None,
        exclude: Annotated[str, typer.Option(
            "--exclude", help="Comma-separated wildcard patterns of files and folders to leave out. Same rules as accli copy and wkube.py.",
        )] = None,
        top: Annotated[int, typer.Option("--top", help="How many of the largest files and folders to list.")] = 20,
):
    """
    Show the largest files and folders in a local folder, largest first.

    Use it to decide what to leave out of an upload: run it with the --include/--exclude you plan to use with accli copy, or the include/exclude in wkube.py, to see what the upload would contain.
    """
    from .AcceleratorTaskDispatcher import _format_bytes
    from .file_filter import folder_stats

    if not folder.is_dir():
        print(f"[bold red]ERROR: Not a folder: {folder}[/bold red]")
        raise typer.Exit(1)

    total, files, folders = folder_stats(folder, include, exclude)

    # Plain output (no colour markup), so file names are shown exactly and tools can read it.
    filtered = " after --include/--exclude" if (include or exclude) else ""
    lines = [f"Folder: {folder.resolve()}", f"Total: {_format_bytes(total)} in {len(files)} files{filtered}", ""]
    for title, items in (("Largest files:", files), ("Largest folders (including everything inside):", folders)):
        lines.append(title)
        if not items:
            lines.append("  (none)")
        for name, item_size in items[:top]:
            lines.append(f"  {_format_bytes(item_size):>10}  {name}")
        if len(items) > top:
            lines.append(f"  ... {len(items) - top} more; use --top to list more")
        lines.append("")
    typer.echo("\n".join(lines).rstrip())


# --- Cache commands group ---
cache_app = typer.Typer(
    help="Inspect or clear accli's local Xet cache.",
    no_args_is_help=True
)
app.add_typer(cache_app, name="cache")


def _cache_server_url() -> str:
    server_url = get_server_url()
    if not server_url:
        print("[bold red]ERROR: No server found. Please run 'accli login' first.[/bold red]")
        raise typer.Exit(1)
    return server_url


@cache_app.command("info")
def cache_info():
    """
    Show the Xet cache folder, its size, and the local vs server GC ID.
    """
    server_url = _cache_server_url()
    try:
        _, access_token, _ = exchange_refresh_token("")
    except typer.Exit:
        access_token = None
    xet_cache.cache_info(server_url, access_token)


@cache_app.command("clear")
def cache_clear(
    all_servers: Annotated[bool, typer.Option("--all", help="Delete the whole accli Xet cache, for every server.")] = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip the confirmation prompt.")] = False,
    force: Annotated[bool, typer.Option("--force", help="Clear even if a mount or another accli upload looks active.")] = False,
):
    """
    Delete the Xet cache for the current server, then save the server's GC ID.
    """
    server_url = _cache_server_url()

    def fetch_access_token() -> str:
        _, access_token, _ = exchange_refresh_token("")
        return access_token

    xet_cache.clear_cache(server_url, fetch_access_token, all_servers=all_servers, yes=yes, force=force)


# --- Certificate commands group ---
cert_app = typer.Typer(
    help="Check or install IIASA's internal storage certificate (needed for mounts, and for downloads on the IIASA network).",
    epilog=AGENT_HELP,
    no_args_is_help=True
)
app.add_typer(cert_app, name="cert")


@cert_app.command("status")
def cert_status(
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON (for scripts and AI agents).")] = False,
):
    """
    Show whether the certificate is installed and whether this computer needs it.

    Exit code 0 if nothing needs doing, 3 if a person must run 'accli cert install'.
    """
    # Always ask the server here, so a new storage certificate shows up right away.
    server_url, access_token = _signed_in_quietly()
    network, warning = (None, None)
    if server_url and access_token:
        network, warning = internal_certs.refresh_from_server(server_url, access_token)

    try:
        trusted = internal_certs.ensure_trusted(install=False)
        cert = internal_certs.current_cert()
    except Exception as e:
        print(f"[bold red]ERROR: {e}[/bold red]")
        raise typer.Exit(1)

    if server_url and access_token:
        needed, reason = internal_certs.cert_needed(server_url, access_token, network)
    else:
        needed, reason = True, "Not logged in (or the session expired), so accli cannot check the network. Run 'accli login'."
    action_required = needed and not trusted

    if as_json:
        typer.echo(json.dumps({
            "certificate_host": cert.host,
            "certificate_sha1": cert.sha1,
            "certificate_source": cert.source,
            "certificate_valid_until": cert.not_after.date().isoformat(),
            "installed": trusted,
            "internal_network": network["internal"] if network else None,
            "needed": needed,
            "action_required": action_required,
            "fix_command": "accli cert install" if action_required else None,
            "reason": reason,
            "warning": warning,
        }, indent=2))
    else:
        print(f"Certificate for {cert.host}: " + ("[green]installed[/green]" if trusted else "[yellow]not installed[/yellow]"))
        print(f"[dim]Fingerprint {cert.sha1}, valid until {cert.not_after:%Y-%m-%d}, "
              f"from {'the Accelerator server' if cert.source == 'server' else 'accli itself'}.[/dim]")
        if warning:
            print(f"[yellow]Warning: {warning}[/yellow]")
        print(reason)
        if action_required:
            print("[yellow]Run 'accli cert install' in your own terminal before downloading data.[/yellow]")
        else:
            print("[green]Nothing to do.[/green]")

    if action_required:
        raise typer.Exit(internal_certs.EXIT_NEEDS_PERSON)


def _signed_in_quietly():
    """(server_url, access_token), or Nones when not logged in. Keeps the login helpers' messages out of the output."""
    import io
    from contextlib import redirect_stdout
    server_url = access_token = None
    with redirect_stdout(io.StringIO()):
        server_url = get_server_url()
        if server_url:
            try:
                access_token = get_access_token()
            except (typer.Exit, SystemExit, Exception):
                access_token = None
    return server_url, access_token


@cert_app.command("install")
def cert_install():
    """
    Install the certificate on this computer (asks for administrator approval on Windows and macOS).
    """
    # Get the current certificate from the server first, if logged in.
    server_url, access_token = _signed_in_quietly()
    if server_url and access_token:
        _, warning = internal_certs.refresh_from_server(server_url, access_token)
        if warning:
            print(f"[yellow]Warning: {warning}[/yellow]")

    try:
        host = internal_certs.current_cert().host
        if internal_certs.ensure_trusted(install=False):
            print(f"[bold green][OK] The certificate for {host} is already installed.[/bold green]")
            return
        if sys.platform == "win32":
            print("[yellow]Approve the Windows administrator prompt to install the certificate.[/yellow]")
        elif sys.platform == "darwin":
            print("[yellow]Enter your Mac password in the dialog to install the certificate.[/yellow]")
        trusted = internal_certs.ensure_trusted(install=True)
    except Exception as e:
        print(f"[bold red]ERROR: Could not install the certificate: {e}[/bold red]")
        raise typer.Exit(1)

    if not trusted:
        print("[bold red]ERROR: The certificate was not installed. Run the command again and approve the prompt, or ask your IT administrator.[/bold red]")
        raise typer.Exit(1)
    print(f"[bold green][OK] The certificate for {host} is installed.[/bold green]")


# --- Mount commands group ---
mount_app = typer.Typer(
    help="Manage mounting Accelerator project spaces locally using hf-mount.",
    no_args_is_help=True
)
app.add_typer(mount_app, name="mount")


def is_windows_drive_mapped(drive: str) -> bool:
    """Non-blocking check if a Windows drive letter is currently mapped using Win32 GetLogicalDrives()."""
    import ctypes
    letter = drive.strip().rstrip(":\\/").upper()
    if len(letter) != 1 or not letter.isalpha():
        return os.path.exists(drive)
    try:
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        return bool(bitmask & (1 << (ord(letter) - ord("A"))))
    except Exception:
        return os.path.exists(f"{letter}:\\")


def find_available_windows_drive(preferred: str) -> str:
    """Finds an available Windows drive letter, starting with preferred, then checking others."""
    import os
    preferred = preferred.upper()
    if not is_windows_drive_mapped(preferred):
        return f"{preferred}:"
        
    # Search order: subsequent letters first, then previous descending to D
    search_order = ["X", "Y", "Z"] + [chr(x) for x in range(ord("V"), ord("D") - 1, -1)]
    for letter in search_order:
        if not is_windows_drive_mapped(letter):
            return f"{letter}:"
            
    raise RuntimeError("No available Windows drive letters found.")


def validate_project_slug(server_url: str, project_slug: str) -> None:
    """
    Validates that project_slug exists on the backend before launching the mount daemon.
    Exchanges the stored refresh token for a cas_token, then calls
    GET /api/v1/aterm-cli/{slug}/ (authenticated via XetCASAuthorizationService).
    - 200 → project exists and user is authorized; proceed with mount
    - 403 / 404 → project not found or no access → exit with clear message
    """
    import requests as _requests
    from accli.token import exchange_refresh_token

    try:
        cas_token, _access_token, _expires = exchange_refresh_token(project_slug)
    except SystemExit:
        raise
    except Exception as e:
        print(f"[bold red]ERROR: Could not obtain access token for project '{project_slug}': {e}[/bold red]")
        raise typer.Exit(1)

    verify_ssl = not bool(os.environ.get("ACCLI_DEBUG"))
    url = f"{server_url.rstrip('/')}/api/v1/aterm-cli/{project_slug}/"
    try:
        resp = _requests.get(
            url,
            headers={"Authorization": f"Bearer {cas_token}"},
            verify=verify_ssl,
            timeout=10,
        )
    except _requests.exceptions.RequestException as e:
        print(f"[bold red]ERROR: Could not reach backend to validate project slug: {e}[/bold red]")
        raise typer.Exit(1)

    if resp.status_code in (403, 404):
        print(f"[bold red]ERROR: Project '{project_slug}' not found or you do not have access.[/bold red]")
        projects_url = f"{server_url.rstrip('/')}/projects/"
        print(f"[yellow]Hint: Check the project slug in the web GUI: [link={projects_url}]{projects_url}[/link][/yellow]")
        raise typer.Exit(1)
    elif not resp.ok:
        print(f"[bold red]ERROR: Unexpected server response ({resp.status_code}) when validating project slug.[/bold red]")
        raise typer.Exit(1)


def start_nfs_watcher(mount_point: str, interval: int):
    """Starts a lightweight background watcher in the user session that notifies Explorer when remote changes occur."""
    import sys
    import subprocess
    from pathlib import Path
    
    watcher_script = Path(__file__).parent / "nfs_watcher.py"
    if not watcher_script.is_file():
        return
    
    # Locate Python interpreter (prefer pythonw to run completely windowless if available)
    py_exec = sys.executable
    parent_dir = Path(py_exec).parent
    pythonw = parent_dir / "pythonw.exe"
    if pythonw.is_file():
        executable = str(pythonw)
    else:
        executable = py_exec
        
    try:
        # DETACHED_PROCESS (0x00000008) | CREATE_NEW_PROCESS_GROUP (0x00000200) | CREATE_NO_WINDOW (0x08000000)
        creationflags = 0x08000008 | 0x00000200
        proc = subprocess.Popen(
            [executable, str(watcher_script), str(mount_point), str(interval)],
            creationflags=creationflags,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True
        )
        pid_file = Path.home() / ".accli" / "nfs_watcher.pid"
        try:
            pid_file.parent.mkdir(parents=True, exist_ok=True)
            pid_file.write_text(str(proc.pid), encoding="utf-8")
        except Exception:
            pass
    except Exception:
        pass


def stop_nfs_watcher(mount_point: str):
    """Signals and stops any active background NFS watcher process."""
    import os
    import subprocess
    from pathlib import Path
    import ctypes
    kernel32 = ctypes.windll.kernel32
    
    # 1. Graceful cooperative shutdown via Windows Named Event
    try:
        EVENT_MODIFY_STATE = 0x0002
        drive = Path(mount_point).drive.upper().rstrip(":")
        evt_name = f"Local\\accli_watcher_{drive}_stop" if drive else "Local\\accli_watcher_stop"
        h_evt = kernel32.OpenEventW(EVENT_MODIFY_STATE, False, evt_name)
        if h_evt:
            kernel32.SetEvent(h_evt)
            kernel32.CloseHandle(h_evt)
            time.sleep(0.1)
    except Exception:
        pass

    # 2. Clean up user-scoped PID file
    pid_file = Path.home() / ".accli" / "nfs_watcher.pid"
    if pid_file.is_file():
        try:
            pid_str = pid_file.read_text(encoding="utf-8").strip()
            if pid_str and pid_str != str(os.getpid()):
                subprocess.run(["taskkill", "/F", "/PID", pid_str], capture_output=True)
        except Exception:
            pass
        try:
            pid_file.unlink()
        except Exception:
            pass


def cleanup_stuck_windows_mount_processes():
    """Terminate any orphaned mount.exe / umount.exe instances that block Windows NFS client."""
    import subprocess
    try:
        subprocess.run(["taskkill", "/f", "/im", "mount.exe"], capture_output=True)
    except Exception:
        pass
    try:
        subprocess.run(["taskkill", "/f", "/im", "umount.exe"], capture_output=True)
        subprocess.run(["taskkill", "/f", "/im", "net.exe"], capture_output=True)
    except Exception:
        pass


def cleanup_stale_rdp_namespace_entries():
    """
    Remove disconnected/stale RDP redirected drive entries (\\\\tsclient\\<drive>) from the user's
    Explorer MyComputer Namespace registry key.
    When Windows Client for NFS (NfsClnt) is active, any dead \\\\tsclient\\<drive> shortcut in
    'This PC' fails in RDPNP and falls through Windows MUP to NfsClnt, which attempts to resolve
    'tsclient' via DNS/NetBIOS/RPC and freezes new Explorer 'This PC' views for 21+ seconds.
    """
    import subprocess
    ps_script = (
        "$activeShares = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)\n"
        "net use 2>$null | ForEach-Object {\n"
        "    if ($_ -match '(\\\\\\\\tsclient\\\\[a-zA-Z0-9_$]+)') {\n"
        "        [void]$activeShares.Add($matches[1])\n"
        "    }\n"
        "}\n"
        "Get-ChildItem 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SessionInfo\\*\\MyComputer\\Namespace\\*' -ErrorAction SilentlyContinue | ForEach-Object {\n"
        "    $clsid = $_.PSChildName\n"
        "    $bag = Get-ItemProperty \"HKCU:\\Software\\Classes\\CLSID\\$clsid\\Instance\\InitPropertyBag\" -ErrorAction SilentlyContinue\n"
        "    if ($bag -and $bag.Target -and $bag.Target -match '^\\\\\\\\tsclient\\\\') {\n"
        "        if (-not $activeShares.Contains($bag.Target)) {\n"
        "            Remove-Item -LiteralPath $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    try:
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            creationflags=0x08000000  # CREATE_NO_WINDOW
        )
    except Exception:
        pass


def is_nfs_daemon_running() -> bool:
    """Check if hf-mount-nfs.exe is currently running."""
    import subprocess
    try:
        res = subprocess.run(["tasklist", "/FI", "IMAGENAME eq hf-mount-nfs.exe"], capture_output=True, text=True, errors="replace")
        return res.stdout is not None and "hf-mount-nfs.exe" in res.stdout
    except Exception:
        return False


def is_nfs_kernel_driver_active() -> bool:
    """Check if the Windows Client for NFS kernel redirector driver (NfsRdr) is loaded and running."""
    import subprocess
    import shutil
    if not shutil.which("mount.exe") and not os.path.isfile("C:\\Windows\\System32\\mount.exe"):
        return False
    try:
        res = subprocess.run(["sc.exe", "query", "NfsRdr"], capture_output=True, text=True, errors="replace")
        if res.stdout and "RUNNING" in res.stdout:
            return True
        # If stopped, try to start it
        subprocess.run(["sc.exe", "start", "NfsRdr"], capture_output=True)
        check = subprocess.run(["sc.exe", "query", "NfsRdr"], capture_output=True, text=True, errors="replace")
        return check.stdout is not None and "RUNNING" in check.stdout
    except Exception:
        return False


def wait_for_nfs_portmapper(host: str, port: int, timeout: float) -> bool:
    """Poll until the NFS daemon's portmapper is accepting TCP connections and is stable."""
    import socket
    start = time.time()
    consecutive_success = 0
    while time.time() - start < timeout:
        try:
            with socket.create_connection((host, port), timeout=0.5):
                consecutive_success += 1
                if consecutive_success >= 2:
                    time.sleep(1.0)
                    return True
        except (socket.error, OSError):
            consecutive_success = 0
            time.sleep(0.3)
    return False


def ensure_nfs_daemon_stable(timeout: float) -> bool:
    """
    Ensure the NFS daemon starts and survives any delayed UMNT packet flushed by Windows NFS client.
    If the daemon exits due to UMNT, re-triggers the Task Scheduler task to start a fresh daemon.
    """
    import subprocess
    for attempt in range(3):
        if not wait_for_nfs_portmapper("127.0.0.1", 111, timeout):
            return False

        # Windows NFS client kernel redirector flushes delayed UMNT within 7-8 seconds of portmapper binding
        exited = False
        for _ in range(16):
            time.sleep(0.5)
            if not is_nfs_daemon_running():
                exited = True
                break

        if not exited:
            # Daemon remained running and stable without being killed by delayed UMNT
            return True

        # Daemon consumed the queued UMNT packet and terminated cleanly. Re-trigger task!
        time.sleep(1.0)
        subprocess.run(["schtasks", "/run", "/tn", "accli-mount-nfs"], capture_output=True)

    return wait_for_nfs_portmapper("127.0.0.1", 111, timeout)


def configure_windows_nfs_drive_cache(drive_str: str):
    """
    Configure per-drive Windows Client for NFS registry settings in HKCU before mounting.
    Disables NfsRdr per-drive lookup/readdir/attribute caching so renamed or recreated
    directories do not serve stale NFS filehandles from the Windows kernel redirector cache.
    """
    letter = drive_str.strip().rstrip(":\\/").upper()
    if len(letter) != 1 or not letter.isalpha():
        return
    try:
        import winreg
        base_key_path = f"Software\\Microsoft\\ClientForNFS\\CurrentVersion\\Persistent\\{letter}"
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, base_key_path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "NFSLookup", 0, winreg.REG_DWORD, 0)
            winreg.SetValueEx(k, "NFSReaddir", 0, winreg.REG_DWORD, 0)
        cache_key_path = f"{base_key_path}\\Cache"
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, cache_key_path, 0, winreg.KEY_SET_VALUE) as ck:
            winreg.SetValueEx(ck, "FileAttributeCache", 0, winreg.REG_DWORD, 0)
            winreg.SetValueEx(ck, "AttributeTimeDelta", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(ck, "RemoteWriteCache", 0, winreg.REG_DWORD, 0)
    except Exception:
        pass


WINDOWS_NFS_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "localhost.")


def _get_windows_boot_epoch() -> int | None:
    """Return approximate Unix epoch (seconds) of the current Windows boot, or None."""
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.GetTickCount64.restype = ctypes.c_uint64
        uptime_secs = kernel32.GetTickCount64() / 1000.0
        return int(time.time() - uptime_secs)
    except Exception:
        return None


def _stale_windows_nfs_hosts_path() -> Path:
    return Path.home() / ".accli" / "nfs_stale_hosts.json"


def _load_stale_windows_nfs_hosts() -> set[str]:
    """Load loopback hosts known to have a pinned stale NfsRdr V_NET_ROOT during the current Windows boot."""
    boot_epoch = _get_windows_boot_epoch()
    if boot_epoch is None:
        return set()
    state_path = _stale_windows_nfs_hosts_path()
    try:
        if not state_path.is_file():
            return set()
        data = json.loads(state_path.read_text(encoding="utf-8"))
        saved_boot = int(data.get("boot_epoch", 0))
        if abs(saved_boot - boot_epoch) > 60:
            return set()
        hosts = data.get("stale_hosts", [])
        return {h for h in hosts if h in WINDOWS_NFS_LOOPBACK_HOSTS}
    except Exception:
        return set()


def _save_stale_windows_nfs_hosts(stale_hosts: set[str]) -> None:
    """Persist loopback hosts known to be pinned stale for the current Windows boot."""
    boot_epoch = _get_windows_boot_epoch()
    if boot_epoch is None:
        return
    state_path = _stale_windows_nfs_hosts_path()
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "boot_epoch": boot_epoch,
            "stale_hosts": [h for h in WINDOWS_NFS_LOOPBACK_HOSTS if h in stale_hosts],
        }
        state_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    except Exception:
        pass


def _is_windows_stale_nfs_handle_error(exc: OSError) -> bool:
    """
    Return True when an OSError indicates Windows NfsRdr received NFS3ERR_STALE
    (mapped to WinError 6 / errno 9 'The handle is invalid') from a pinned kernel
    V_NET_ROOT still carrying an older hf-mount-nfs.exe filehandle generation.
    """
    return getattr(exc, "winerror", None) == 6 or exc.errno == 9


def _broadcast_windows_drive_change(drive_root: str, arrival: bool = True) -> None:
    """
    Notify already-open Windows Explorer windows ('This PC' and the navigation pane)
    immediately when a network drive is added or removed, instead of waiting for Explorer's
    background refresh.
    """
    letter = drive_root.strip().rstrip(":\\/").upper()
    if len(letter) != 1 or not letter.isalpha():
        return
    try:
        import ctypes
        from ctypes import wintypes

        class _DEV_BROADCAST_VOLUME(ctypes.Structure):
            _fields_ = [
                ("dbcv_size", wintypes.DWORD),
                ("dbcv_devicetype", wintypes.DWORD),
                ("dbcv_reserved", wintypes.DWORD),
                ("dbcv_unitmask", wintypes.DWORD),
                ("dbcv_flags", wintypes.WORD),
            ]

        vol = _DEV_BROADCAST_VOLUME(
            ctypes.sizeof(_DEV_BROADCAST_VOLUME),
            0x00000002,  # DBT_DEVTYP_VOLUME
            0,
            1 << (ord(letter) - ord("A")),
            0x0002,  # DBTF_NET
        )
        result = ctypes.c_size_t(0)
        ctypes.windll.user32.SendMessageTimeoutW(
            0xFFFF,  # HWND_BROADCAST
            0x0219,  # WM_DEVICECHANGE
            0x8000 if arrival else 0x8004,  # DBT_DEVICEARRIVAL / DBT_DEVICEREMOVECOMPLETE
            ctypes.byref(vol),
            0x0002,  # SMTO_ABORTIFHUNG
            500,
            ctypes.byref(result),
        )
    except Exception:
        pass
    try:
        import ctypes
        shell32 = ctypes.windll.shell32
        pidl = ctypes.c_void_p()
        # CSIDL_DRIVES (0x0011) = 'This PC'
        if shell32.SHGetSpecialFolderLocation(None, 0x0011, ctypes.byref(pidl)) == 0 and pidl:
            try:
                # SHCNE_UPDATEDIR (0x00001000), SHCNF_IDLIST | SHCNF_FLUSHNOWAIT (0x2000)
                shell32.SHChangeNotify(0x00001000, 0x2000, pidl, None)
            finally:
                ctypes.windll.ole32.CoTaskMemFree(pidl)
    except Exception:
        pass


def configure_windows_explorer_drive_label(drive_root: str, label: str = "", host: str = "127.0.0.1", notify: bool = True):
    r"""
    Set the Windows Explorer MountPoints2 label for \\<host>\! and broadcast shell notifications
    so Explorer displays the project/share name instead of a generic 'Network Drive (W:)'.
    """
    display_label = f"Accelerator ({label})" if label else "Accelerator"
    try:
        import winreg
        for subkey in (f"##{host}#!", f"##{host}#!#"):
            key_path = f"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2\\{subkey}"
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "_LabelFromReg", 0, winreg.REG_SZ, display_label)
    except Exception:
        pass
    if not notify:
        return
    try:
        import ctypes
        # SHCNE_DRIVEADD (0x00000100), SHCNE_RENAMEFOLDER (0x00020000), SHCNE_UPDATEITEM (0x00002000)
        # SHCNF_PATHW | SHCNF_FLUSHNOWAIT (0x2005)
        ctypes.windll.shell32.SHChangeNotify(0x00000100, 0x2005, drive_root, None)
        ctypes.windll.shell32.SHChangeNotify(0x00020000, 0x2005, drive_root, None)
        ctypes.windll.shell32.SHChangeNotify(0x00002000, 0x2005, drive_root, None)
    except Exception:
        pass
    _broadcast_windows_drive_change(drive_root, arrival=True)


def map_windows_network_drive(mount_point_abs, max_attempts: int, label: str = "") -> tuple[bool, str]:
    """
    Attempt to map the NFS share to the requested drive letter using mount.exe.
    Retries with cleanup if Windows NFS client returns a transient error, and falls back
    across loopback UNC host aliases if Windows NfsRdr has pinned a stale kernel V_NET_ROOT.
    """
    import subprocess
    cleanup_stale_rdp_namespace_entries()
    target_str = str(mount_point_abs).rstrip("\\/")
    if re.match(r"^[a-zA-Z]$", target_str):
        target_str += ":"
    configure_windows_nfs_drive_cache(target_str)

    last_err = ""
    drive_root = str(mount_point_abs).rstrip("\\/") + "\\"
    stale_hosts: set[str] = _load_stale_windows_nfs_hosts()
    # If all aliases were previously marked stale, retry from the start in case the user released handles
    if len(stale_hosts) >= len(WINDOWS_NFS_LOOPBACK_HOSTS):
        stale_hosts.clear()
    host_index = next(
        (i for i, h in enumerate(WINDOWS_NFS_LOOPBACK_HOSTS) if h not in stale_hosts),
        0,
    )
    total_attempts = max(max_attempts, len(WINDOWS_NFS_LOOPBACK_HOSTS))

    for attempt in range(1, total_attempts + 1):
        nfs_host = WINDOWS_NFS_LOOPBACK_HOSTS[host_index]
        unc_share = f"\\\\{nfs_host}\\!"
        mount_cmd = [
            "C:\\Windows\\System32\\mount.exe",
            "-o", "mtype=soft",
            "-o", "timeout=2",
            "-o", "retry=2",
            "-o", "rsize=32",
            "-o", "wsize=32",
            "-o", "anon",
            "-o", "nolock",
            unc_share,
            target_str,
        ]
        print(f"[cyan]Mapping network drive [white]{target_str}[/white] ({unc_share})...[/cyan]")
        configure_windows_explorer_drive_label(drive_root, label, host=nfs_host, notify=False)
        cleanup_stuck_windows_mount_processes()

        # Ensure any prior accli-umount-nfs task has finished and NfsClnt is RUNNING (prevents Network Error - 1222)
        for _ in range(10):
            umount_check = subprocess.run(["schtasks", "/query", "/tn", "accli-umount-nfs"], capture_output=True, text=True, errors="replace")
            clnt_check = subprocess.run(["sc.exe", "query", "NfsClnt"], capture_output=True, text=True, errors="replace")
            if (not umount_check.stdout or "Running" not in umount_check.stdout) and (clnt_check.stdout and "RUNNING" in clnt_check.stdout):
                break
            time.sleep(0.5)

        # If daemon died before or between attempts, revive it
        if not is_nfs_daemon_running():
            subprocess.run(["schtasks", "/run", "/tn", "accli-mount-nfs"], capture_output=True)
            wait_for_nfs_portmapper("127.0.0.1", 111, 10.0)

        try:
            res = subprocess.run(mount_cmd, capture_output=True, text=True, errors="replace", timeout=15)
            if res.returncode == 0:
                # Confirm drive is actually mounted and queryable
                drive_ready = False
                stale_handle = False
                empty_ok_count = 0
                for _ in range(10):
                    try:
                        if os.path.exists(drive_root):
                            entries = os.listdir(drive_root)
                            if len(entries) > 0:
                                drive_ready = True
                                configure_windows_explorer_drive_label(drive_root, label, host=nfs_host)
                                return True, (res.stdout or "").strip()
                            empty_ok_count += 1
                            if empty_ok_count >= 2:
                                drive_ready = True
                                configure_windows_explorer_drive_label(drive_root, label, host=nfs_host)
                                return True, (res.stdout or "").strip()
                    except OSError as exc:
                        if _is_windows_stale_nfs_handle_error(exc):
                            stale_handle = True
                            break
                    time.sleep(0.5)

                if stale_handle:
                    # Windows NfsRdr is NOT_STOPPABLE and has pinned a stale V_NET_ROOT for unc_share
                    # (from an earlier hf-mount-nfs.exe generation). Unmap the drive letter and switch
                    # to another loopback UNC hostname so NfsRdr creates a fresh V_NET_ROOT without
                    # restarting the healthy NFS daemon.
                    stale_hosts.add(nfs_host)
                    _save_stale_windows_nfs_hosts(stale_hosts)
                    try:
                        subprocess.run(["net", "use", target_str, "/delete", "/y"], capture_output=True, timeout=5)
                    except subprocess.TimeoutExpired:
                        cleanup_stuck_windows_mount_processes()
                    next_index = next(
                        (i for i, h in enumerate(WINDOWS_NFS_LOOPBACK_HOSTS) if h not in stale_hosts),
                        None,
                    )
                    if next_index is not None:
                        host_index = next_index
                        next_host = WINDOWS_NFS_LOOPBACK_HOSTS[host_index]
                        print(
                            f"[yellow]Stale Windows NFS kernel cache detected for {unc_share}; "
                            f"switching to \\\\{next_host}\\!...[/yellow]"
                        )
                        continue
                    aliases = ", ".join(WINDOWS_NFS_LOOPBACK_HOSTS)
                    return False, (
                        f"Windows NFS kernel driver (NfsRdr) has pinned stale mount handles for all "
                        f"loopback aliases ({aliases}). Close any Explorer windows or processes still "
                        f"using {target_str} or restart Windows to clear the kernel NFS cache."
                    )

                if not drive_ready:
                    last_err = f"mount.exe reported success but drive {drive_root} was empty or not accessible"
                    # Clean up the stale mount connection and reset NfsClnt so next attempt can remount fresh
                    subprocess.run(["net", "use", target_str, "/delete", "/y"], capture_output=True)
                    subprocess.run(["schtasks", "/run", "/tn", "accli-umount-nfs"], capture_output=True)
                    for _ in range(16):
                        time.sleep(0.5)
                        umount_check = subprocess.run(["schtasks", "/query", "/tn", "accli-umount-nfs"], capture_output=True, text=True, errors="replace")
                        clnt_check = subprocess.run(["sc.exe", "query", "NfsClnt"], capture_output=True, text=True, errors="replace")
                        if (not umount_check.stdout or "Running" not in umount_check.stdout) and (clnt_check.stdout and "RUNNING" in clnt_check.stdout):
                            break
            else:
                last_err = (res.stderr or res.stdout or "").strip()
                if "85" in last_err or "already in use" in last_err.lower():
                    # Release stale network drive letter without unmounting the daemon UNC path
                    subprocess.run(["net", "use", target_str, "/delete", "/y"], capture_output=True)
                    time.sleep(1.0)
        except subprocess.TimeoutExpired:
            last_err = "mount.exe command timed out"
            cleanup_stuck_windows_mount_processes()
        except Exception as e:
            last_err = str(e)

        if attempt < total_attempts:
            # Check if daemon needs recovery
            if not is_nfs_daemon_running():
                subprocess.run(["schtasks", "/run", "/tn", "accli-mount-nfs"], capture_output=True)
            wait_for_nfs_portmapper("127.0.0.1", 111, 3.0)
            time.sleep(1.0 + (attempt * 0.5))

    return False, last_err


def enable_windows_nfs_features():
    """Automatically check and enable Windows Client for NFS features, registry key, and Task Scheduler gateway if needed."""
    import subprocess
    import tempfile
    import os

    # Pick up a new storage certificate from the server (once a day) before checking for it.
    refresh_storage_cert_if_due(get_server_url())
    try:
        storage_cert = internal_certs.current_cert()
    except Exception as e:
        print(f"[bold red]ERROR: {e}[/bold red]")
        raise typer.Exit(1)

    print("[cyan]Auditing Windows Client for NFS system configuration...[/cyan]")

    # 1. Non-elevated audit queries for Features, Registry, and Task Scheduler Gateway
    check_script = (
        "$nfsEnabled = Test-Path 'C:\\Windows\\System32\\mount.exe'\n"
        "\n"
        "$regEnabled = $false\n"
        "$regPath = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System'\n"
        "if (Test-Path $regPath) {\n"
        "    $val = Get-ItemProperty -Path $regPath -Name 'EnableLinkedConnections' -ErrorAction SilentlyContinue\n"
        "    if ($val -and $val.EnableLinkedConnections -eq 1) { $regEnabled = $true }\n"
        "}\n"
        "\n"
        "$anonEnabled = $false\n"
        "$anonPath = 'HKLM:\\SOFTWARE\\Microsoft\\ClientForNFS\\CurrentVersion\\Default'\n"
        "if (Test-Path $anonPath) {\n"
        "    $valUid = Get-ItemProperty -Path $anonPath -Name 'AnonymousUid' -ErrorAction SilentlyContinue\n"
        "    $valGid = Get-ItemProperty -Path $anonPath -Name 'AnonymousGid' -ErrorAction SilentlyContinue\n"
        "    if ($null -ne $valUid -and $valUid.AnonymousUid -eq 0 -and $null -ne $valGid -and $valGid.AnonymousGid -eq 0) { $anonEnabled = $true }\n"
        "}\n"
        "\n"
        "$cacheEnabled = $false\n"
        "$cachePath = 'HKLM:\\SOFTWARE\\Microsoft\\ClientForNFS\\CurrentVersion\\Users\\Default\\Cache'\n"
        "if (Test-Path $cachePath) {\n"
        "    $valDelta = Get-ItemProperty -Path $cachePath -Name 'AttributeTimeDelta' -ErrorAction SilentlyContinue\n"
        "    if ($null -ne $valDelta -and $valDelta.AttributeTimeDelta -ge 1) { $cacheEnabled = $true }\n"
        "}\n"
        "\n"
        "$taskEnabled = $false\n"
        "if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {\n"
        "    $t = Get-ScheduledTask -TaskName 'accli-mount-nfs' -ErrorAction SilentlyContinue\n"
        "    if ($t) {\n"
        "        $taskEnabled = $true\n"
        "        if ($t.Settings.ExecutionTimeLimit -ne 'PT0S' -and $t.Settings.ExecutionTimeLimit -ne 'P0D' -and -not [string]::IsNullOrEmpty($t.Settings.ExecutionTimeLimit)) {\n"
        "            try {\n"
        "                $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)\n"
        "                Set-ScheduledTask -TaskName 'accli-mount-nfs' -Settings $s -ErrorAction Stop | Out-Null\n"
        "            } catch {\n"
        "                $taskEnabled = $false\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "} else {\n"
        "    $query = schtasks /query /tn 'accli-mount-nfs' 2> $null\n"
        "    if ($LASTEXITCODE -eq 0) { $taskEnabled = $true }\n"
        "}\n"
        "\n"
        "\n"
        f"$certEnabled = Test-Path 'Cert:\\LocalMachine\\Root\\{storage_cert.sha1}'\n"
        "\n"
        "Write-Output \"NFS:$nfsEnabled;REG:$regEnabled;ANON:$anonEnabled;CACHE:$cacheEnabled;TASK:$taskEnabled;CERT:$certEnabled\""
    )
    
    check_cmd = [
        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
        check_script
    ]
    
    nfs_ok = False
    reg_ok = False
    anon_ok = False
    cache_ok = False
    task_ok = False
    cert_ok = False

    try:
        res = subprocess.run(check_cmd, capture_output=True, text=True, errors="replace", check=True)
        output = (res.stdout or "").strip()
        for part in output.split(';'):
            if part.startswith("NFS:"):
                nfs_ok = (part.split(':')[1].lower() == 'true')
            elif part.startswith("REG:"):
                reg_ok = (part.split(':')[1].lower() == 'true')
            elif part.startswith("ANON:"):
                anon_ok = (part.split(':')[1].lower() == 'true')
            elif part.startswith("CACHE:"):
                cache_ok = (part.split(':')[1].lower() == 'true')
            elif part.startswith("TASK:"):
                task_ok = (part.split(':')[1].lower() == 'true')
            elif part.startswith("CERT:"):
                cert_ok = (part.split(':')[1].lower() == 'true')
    except Exception as e:
        print(f"[yellow]Warning: Could not audit current Windows NFS settings: {e}[/yellow]")
    
    # Require general registry settings, Anonymous mappings, and Cache policies to be correct
    reg_ok = reg_ok and anon_ok and cache_ok
    
    if nfs_ok and reg_ok and task_ok and cert_ok:
        # Ensure run-umount-helper.ps1 includes fast nfsclnt termination and NfsRdr/NfsClnt kernel cache flush
        try:
            umount_helper = Path("C:/ProgramData/accli/run-umount-helper.ps1")
            if umount_helper.is_file():
                content = umount_helper.read_text(encoding="utf-8", errors="ignore")
                if 'Stop-Process -Name "nfsclnt"' not in content:
                    umount_helper.write_text(
                        'try {\n'
                        '    if (Get-Command Stop-ScheduledTask -ErrorAction SilentlyContinue) {\n'
                        '        Stop-ScheduledTask -TaskName "accli-mount-nfs" -ErrorAction SilentlyContinue | Out-Null\n'
                        '    } else {\n'
                        '        schtasks /end /tn "accli-mount-nfs" 2> $null | Out-Null\n'
                        '    }\n'
                        '} catch {}\n\n'
                        'try {\n'
                        '    Get-CimInstance Win32_Process -Filter "name=\'hf-mount-nfs.exe\'" | ForEach-Object {\n'
                        '        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue | Out-Null\n'
                        '    }\n'
                        '} catch {}\n\n'
                        '# Force-kill nfsclnt.exe so NfsClnt never hangs in STOP_PENDING, then cycle NfsRdr & NfsClnt to flush stale kernel V_NET_ROOT cache\n'
                        'try {\n'
                        '    Stop-Process -Name "nfsclnt" -Force -ErrorAction SilentlyContinue | Out-Null\n'
                        '    Stop-Service -Name "NfsClnt" -Force -ErrorAction SilentlyContinue | Out-Null\n'
                        '    Stop-Service -Name "NfsRdr" -Force -ErrorAction SilentlyContinue | Out-Null\n'
                        '    Start-Service -Name "NfsRdr" -ErrorAction SilentlyContinue | Out-Null\n'
                        '    for ($i = 0; $i -lt 5; $i++) {\n'
                        '        $svc = Get-Service -Name "NfsClnt" -ErrorAction SilentlyContinue\n'
                        '        if ($svc -and $svc.Status -eq \'Running\') { break }\n'
                        '        Start-Service -Name "NfsClnt" -ErrorAction SilentlyContinue | Out-Null\n'
                        '        Start-Sleep -Milliseconds 500\n'
                        '    }\n'
                        '} catch {}\n',
                        encoding="utf-8",
                    )
        except Exception:
            pass
        print("[bold green][OK] Windows NFS client features, registry policies, Task Scheduler gateway, and IIASA storage certificate are already configured.[/bold green]")
        return

    if nfs_ok and reg_ok and task_ok:
        # Everything else is set up already (e.g. users from before the certificate was added):
        # install just the certificate rather than re-running the whole administrator setup.
        # Always, not only on the IIASA network: the mount may outlive a network change.
        require_storage_cert(always=True)
        return

    if not internal_certs.can_prompt():
        # An AI agent or script cannot approve the administrator prompt; a person has to.
        typer.echo(
            "ACTION REQUIRED: a person must run the one-time Windows mount setup.\n"
            "It needs administrator approval, which cannot be given here (no interactive terminal).\n"
            "Ask the user to run this once in their own terminal, then retry:\n"
            "    accli mount start <project-slug>",
            err=True,
        )
        raise typer.Exit(internal_certs.EXIT_NEEDS_PERSON)

    if not cert_ok:
        print(f"[yellow]The IIASA storage certificate ({storage_cert.host}) must be installed for direct data transfer.[/yellow]")
    print("[yellow]Administrative setup is required to configure the Windows NFS mount gateway.[/yellow]")
    print("[italic]A UAC administrator elevation prompt will appear shortly. Please approve it...[/italic]")
    
    # 2. Locate and load the static setup-nfs.ps1 script (Single Source of Truth)
    import sys
    from pathlib import Path
    
    script_dir = Path(__file__).parent
    if hasattr(sys, "_MEIPASS"):
        setup_script_path = Path(sys._MEIPASS) / "setup-nfs.ps1"
    else:
        setup_script_path = script_dir / "setup-nfs.ps1"

    if not setup_script_path.is_file():
        # Fallback to dev workspace relative path just in case
        dev_path = (script_dir / ".." / "accli" / "setup-nfs.ps1").resolve()
        if dev_path.is_file():
            setup_script_path = dev_path
        else:
            print("[bold red]ERROR: Windows NFS Setup script 'setup-nfs.ps1' not found inside package.[/bold red]")
            raise typer.Exit(1)

    try:
        setup_script_content = setup_script_path.read_text(encoding="utf-8")
    except Exception as e:
        print(f"[bold red]ERROR: Failed to read setup-nfs.ps1: {e}[/bold red]")
        raise typer.Exit(1)
        
    temp_dir = tempfile.gettempdir()
    temp_file_path = os.path.join(temp_dir, "accli_nfs_setup.ps1")
    temp_cert_path = os.path.join(temp_dir, f"accli-storage-{storage_cert.sha1}.crt")

    try:
        with open(temp_file_path, "w", encoding="utf-8") as f:
            f.write(setup_script_content)

        try:
            import shutil
            shutil.copyfile(storage_cert.path, temp_cert_path)
        except Exception as e:
            print(f"[bold red]ERROR: {e}[/bold red]")
            raise typer.Exit(1)

        # Build arguments for Start-Process to pass state as parameters
        ps_params = [f'-CertPath "{temp_cert_path}"', f'-ExpectedThumbprint {storage_cert.sha1}']
        if nfs_ok:
            ps_params.append("-NfsAlreadyEnabled")
        if reg_ok:
            ps_params.append("-RegAlreadyEnabled")
        
        params_str = " ".join(ps_params)
        elevate_cmd = [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            f"Start-Process powershell.exe -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"{temp_file_path}\" {params_str}' -Verb RunAs -Wait"
        ]
        
        result = subprocess.run(elevate_cmd, capture_output=True, text=True, errors="replace")
        if result.returncode != 0:
            print("[bold red][ERROR] Administrative configuration failed or UAC prompt was denied.[/bold red]")
            if result.stderr:
                print(f"[red]{result.stderr.strip()}[/red]")
            raise typer.Exit(1)
            
        # The elevated script's exit code is not passed back through Start-Process, so check the result directly.
        if not internal_certs.windows_cert_installed(storage_cert):
            print(f"[bold red][ERROR] The IIASA storage certificate ({storage_cert.host}) was not installed.[/bold red]")
            print("[yellow]It is required for direct data transfer. Run 'accli mount start' again and approve the administrator prompt.[/yellow]")
            raise typer.Exit(1)

        print("[bold green][OK] Elevated administrative setup completed successfully![/bold green]")

        # Verify if kernel driver is loaded; if active, restart is NOT required and we continue mounting
        if is_nfs_kernel_driver_active():
            print("[bold green][OK] Windows NFS kernel redirector is active. Continuing with mount...[/bold green]")
            return

        print("")
        print("[bold yellow][WARNING] IMPORTANT: A Windows system restart is required for the new NFS Client features and registry policies to take effect.[/bold yellow]")
        print("[bold yellow]Please restart your computer, then run 'accli mount start' again to mount your drive passwordlessly![/bold yellow]")
        print("")
        raise typer.Exit(0)
            
    except Exception as e:
        if isinstance(e, typer.Exit):
            raise e
        print(f"[bold red]ERROR: Administrative configuration could not be executed: {e}[/bold red]")
        print("[yellow]Please run the following commands manually in an elevated/Administrator PowerShell window:[/yellow]")
        print("  Enable-WindowsOptionalFeature -Online -FeatureName ServicesForNFS-ClientOnly -All")
        print("  Enable-WindowsOptionalFeature -Online -FeatureName ClientForNFS-Infrastructure -All")
        print("  reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v EnableLinkedConnections /t REG_DWORD /d 1 /f")
        raise typer.Exit(1)
    finally:
        for path in (temp_file_path, temp_cert_path):
            if os.path.exists(path):
                try:
                    os.remove(path)
                except Exception:
                    pass


@mount_app.command("start", epilog=AGENT_COMMAND_NOTE)
def mount_start(
    project_slug: Annotated[str, typer.Argument(help="Unique Accelerator project slug, bucket, or repository ID.")],
    mount_point: Annotated[Path, typer.Argument(help="Local directory path where the filesystem will be mounted. (Defaults: W: or first available drive on Windows, ~/accelerator/mnt/<project_slug> on Unix/Linux).")] = None,
    mode: Annotated[str, typer.Option("--mode", "-m", help="Mounting mode: 'bucket' (read-write, default) or 'repo' (read-only).")] = "bucket",
    fuse: Annotated[bool, typer.Option("--fuse", "-f", help="Use FUSE backend instead of the default NFS backend.")] = False,
    overlay: Annotated[bool, typer.Option("--overlay", "-o", help="Enable overlay mode (local writes only, remote read-only).")] = False,
    read_only: Annotated[bool, typer.Option("--read-only", "-r", help="Force read-only mount.")] = False,
    binary_version: Annotated[str, typer.Option("--binary-version", "-b", help="Specific hf-mount release version to download.")] = mount_downloader.DEFAULT_VERSION,
):
    """
    Start a mount as a background daemon.

    Mounting always needs the IIASA storage certificate, because a mount keeps running when the computer moves onto the IIASA network.
    """
    from . import mount_downloader
    import platform
    import re
    import json
    
    sys_name = platform.system()
    
    # Get credentials
    try:
        token = get_token()
        server_url = get_server_url()
        if not token:
            print("[bold red]ERROR: No token found. Please run 'accli login' first.[/bold red]")
            raise typer.Exit(1)
    except Exception as e:
        if isinstance(e, typer.Exit):
            raise e
        print(f"[bold red]ERROR: Could not retrieve login details. Please run 'accli login' first. Details: {e}[/bold red]")
        raise typer.Exit(1)

    # Validate mode
    if mode == "repo":
        print("[bold red]ERROR: 'repo' mode is not implemented yet. Please use 'bucket' mode.[/bold red]")
        raise typer.Exit(1)
    elif mode != "bucket":
        print("[bold red]ERROR: Mode must be either 'bucket' or 'repo'.[/bold red]")
        raise typer.Exit(1)

    # Validate project slug against backend before doing any heavy work
    print(f"[cyan]Validating project '{project_slug}'...[/cyan]")
    validate_project_slug(server_url, project_slug)

    # hf-mount writes through the same Xet cache: stop if it may reference cleaned-up data.
    # The access token from validation is cached in memory, so this makes no extra request.
    _, mount_access_token, _ = exchange_refresh_token(project_slug)
    xet_cache.check_gc_id(server_url, mount_access_token)

    # Ensure binaries are downloaded and cached
    try:
        mount_downloader.ensure_binaries(version=binary_version, use_fuse=fuse)
    except Exception as e:
        print(f"[bold red]ERROR: Binary download/preparation failed: {e}[/bold red]")
        raise typer.Exit(1)

    # Standardize mount_point and handle defaults / auto-selection
    if sys_name == "Windows":
        if is_nfs_daemon_running():
            config_file = Path("C:/ProgramData/accli/mount_config.json")
            active_msg = ""
            if config_file.is_file():
                try:
                    import json
                    cfg = json.loads(config_file.read_text(encoding="utf-8"))
                    active_msg = f" for project '{cfg.get('project_slug')}' at '{cfg.get('mount_point')}'"
                except Exception:
                    pass
            print(f"[bold red]ERROR: A mount daemon is already running{active_msg}.[/bold red]")
            print("[yellow]Please run 'accli mount stop' to unmount before starting a new mount.[/yellow]")
            raise typer.Exit(1)

        if mount_point is None:
            # Auto-detect available drive letter starting with W
            try:
                drive = find_available_windows_drive("W")
                mount_point_abs = Path(drive)
                print(f"[cyan]No mount point specified. Selected available drive letter: [bold white]{drive}[/bold white][/cyan]")
            except Exception as e:
                print(f"[bold red]ERROR: {e}[/bold red]")
                raise typer.Exit(1)
        else:
            mount_point_str = str(mount_point).strip()
            if re.match(r"^[a-zA-Z]:?[\\/]*$", mount_point_str):
                drive_letter = mount_point_str[0].upper()
                if is_windows_drive_mapped(drive_letter):
                    print(f"[yellow]Warning: Drive '{drive_letter}:' is already in use.[/yellow]")
                    try:
                        fallback_drive = find_available_windows_drive("W")
                        print(f"[cyan]Falling back to first available drive: [bold white]{fallback_drive}[/bold white][/cyan]")
                        mount_point_abs = Path(fallback_drive)
                    except Exception as e:
                        print(f"[bold red]ERROR: Drive is in use and no alternative could be found: {e}[/bold red]")
                        raise typer.Exit(1)
                else:
                    mount_point_abs = Path(f"{drive_letter}:")
            else:
                mount_point_abs = mount_point.resolve()
    else:
        if mount_point is None:
            # Default mount point on Unix: ~/accelerator/mnt/<project_slug>
            mnt_dir = Path.home() / "accelerator" / "mnt" / project_slug
            mnt_dir.mkdir(parents=True, exist_ok=True)
            mount_point_abs = mnt_dir.resolve()
            print(f"[cyan]No mount point specified. Selected default directory: [bold white]{mount_point_abs}[/bold white][/cyan]")
        else:
            mount_point_abs = mount_point.resolve()

    # Reads from a mount may go directly to IIASA's internal storage, now or after the computer
    # moves onto the IIASA network, so a mount always needs the certificate.
    # (On Windows this is part of the administrator setup in enable_windows_nfs_features.)
    if sys_name != "Windows":
        require_storage_cert(server_url, always=True)

    # Construct environment
    env = os.environ.copy()
    env["ACCELERATOR_MOUNT"] = "1"
    env["ACC_ENDPOINT"] = server_url
    env["ACC_CAS_ENDPOINT"] = f"{server_url.rstrip('/')}/api/xet-cas"
    env["ACC_TOKEN"] = token
    cache_base = Path("C:/ProgramData/accli/cache") if sys_name == "Windows" else Path.home() / ".accli" / "cache"
    xet_cache.xet_cache_dir(server_url).mkdir(parents=True, exist_ok=True)
    (cache_base / "hf-mount").mkdir(parents=True, exist_ok=True)
    env["HF_XET_CACHE"] = str(xet_cache.xet_cache_dir(server_url))
    env["HF_HOME"] = str(cache_base)
    env["XDG_CACHE_HOME"] = str(cache_base)

    if sys_name == "Windows":
        # Enable Windows NFS Client features if needed
        enable_windows_nfs_features()
        
        hf_mount_bin = mount_downloader.get_binary_path("hf-mount-nfs")
        if not hf_mount_bin.is_file():
            import shutil
            found_bin = shutil.which("hf-mount-nfs")
            if found_bin:
                hf_mount_bin = Path(found_bin)
            else:
                print("[bold red]ERROR: hf-mount-nfs binary not found in cache or system PATH.[/bold red]")
                raise typer.Exit(1)

        # Windows NFS Mount Setup
        db_path = os.path.normpath(get_db_path())
        args = [
            str(hf_mount_bin),
            "--token-file", db_path,
            "--hub-endpoint", server_url,
            "--cache-dir", str(cache_base / "hf-mount"),
            mode,
            project_slug,
            str(mount_point_abs)
        ]
        if overlay:
            args.append("--overlay")
        if read_only:
            args.append("--read-only")

        print(f"[bold cyan]Starting Windows NFS mount for project '[white]{project_slug}[/white]' at '[white]{mount_point_abs}[/white]' in background...[/bold cyan]")
        
        # Prepare background logger
        log_file_path = Path.home() / ".accli" / "mount.log"
        # Ensure directory exists
        log_file_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            log_file = open(log_file_path, "a", encoding="utf-8")
        except Exception:
            log_file = subprocess.DEVNULL

        import subprocess
        try:
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            is_admin = False

        # Try to use Windows Task Scheduler to bypass UAC if registered
        has_task = False
        if not is_admin:
            try:
                task_check = subprocess.run(["schtasks", "/query", "/tn", "accli-mount-nfs"], capture_output=True, text=True, errors="replace")
                if task_check.returncode == 0:
                    has_task = True
            except Exception:
                pass

        if has_task:
            print("[cyan]Triggering elevated NFS mount via Task Scheduler (no UAC prompt)...[/cyan]")
            config_dir = Path("C:/ProgramData/accli")
            try:
                config_dir.mkdir(parents=True, exist_ok=True)
                
                # Copy binary to C:\ProgramData\accli to avoid profile execution policies for SYSTEM user
                target_bin = config_dir / "hf-mount-nfs.exe"
                try:
                    import shutil
                    import sys
                    if not target_bin.is_file() or target_bin.stat().st_size != hf_mount_bin.stat().st_size:
                        shutil.copy2(hf_mount_bin, target_bin)
                    
                    # Copy MSVC runtime DLLs to ProgramData so SYSTEM user can find them when running as a background task
                    base_prefix = Path(sys.base_exec_prefix)
                    for dll_name in ["vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll"]:
                        dll_path = base_prefix / dll_name
                        if not dll_path.is_file():
                            found = shutil.which(dll_name)
                            if found:
                                dll_path = Path(found)
                        
                        target_dll = config_dir / dll_name
                        if dll_path.is_file():
                            if not target_dll.is_file() or target_dll.stat().st_size != dll_path.stat().st_size:
                                try:
                                    shutil.copy2(dll_path, target_dll)
                                except Exception:
                                    pass
                except Exception:
                    pass
                
                config_data = {
                    "token": token,
                    "server_url": server_url,
                    "mode": mode,
                    "project_slug": project_slug,
                    "mount_point": str(mount_point_abs),
                    "hf_mount_bin": str(target_bin),
                    "db_path": db_path,
                    "overlay": overlay,
                    "read_only": read_only,
                    "skip_auto_mount": True  # Force daemon only, we will map the drive letter in the user session!
                }
                config_file = config_dir / "mount_config.json"
                config_file.write_text(json.dumps(config_data, indent=2), encoding="utf-8")
                
                run_res = subprocess.run(["schtasks", "/run", "/tn", "accli-mount-nfs"], capture_output=True, text=True, errors="replace")
                if run_res.returncode == 0:
                    print("[cyan]Waiting for elevated NFS daemon to initialize...[/cyan]")
                    if not ensure_nfs_daemon_stable(15.0):
                        print("[bold red][ERROR] Timed out waiting for NFS daemon to bind to 127.0.0.1:111.[/bold red]")
                        raise typer.Exit(1)
                    
                    # Map the network drive in the CURRENT user session (so it is visible in Explorer)
                    success, err_msg = map_windows_network_drive(mount_point_abs, 5, label=project_slug)
                    if success:
                        start_nfs_watcher(str(mount_point_abs), interval=30)
                        print(f"[bold green][OK] NFS mount successfully mapped at [white]{mount_point_abs}[/white]![/bold green]")
                        print("[cyan]Use 'umount' or 'accli mount stop' to unmount the drive.[/cyan]")
                        return
                    else:
                        print(f"[bold red][ERROR] NFS daemon started, but failed to map drive {mount_point_abs} in user session.[/bold red]")
                        if err_msg:
                            print(f"[red]{err_msg}[/red]")
                        # Clean up the spawned daemon so a failed mount does not leave a zombie daemon running
                        subprocess.run(["schtasks", "/run", "/tn", "accli-umount-nfs"], capture_output=True)
                        print("[yellow]Tip: Make sure Windows NFS client feature was fully enabled and the PC was restarted.[/yellow]")
                        raise typer.Exit(1)
                else:
                    print("[bold red][ERROR] Failed to execute Scheduled Task 'accli-mount-nfs'.[/bold red]")
                    if run_res.stderr:
                        print(f"[red]{run_res.stderr.strip()}[/red]")
                    print("[yellow]Falling back to UAC elevation...[/yellow]")
                    has_task = False
            except Exception as e:
                if isinstance(e, typer.Exit) or type(e).__name__ == "Exit":
                    raise e
                print(f"[bold red]ERROR: Task Scheduler trigger failed: {e}[/bold red]")
                print("[yellow]Falling back to UAC elevation...[/yellow]")
                has_task = False

        # Fallback or standard spawn path
        try:
            if is_admin:
                process = subprocess.Popen(
                    args,
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW
                )
                print(f"[cyan]Waiting for NFS daemon to initialize...[/cyan]")
                time.sleep(1.0)
                
                # Check if process crashed on boot
                if process.poll() is not None:
                    print(f"[bold red][ERROR] NFS daemon failed to start (exit code {process.returncode}).[/bold red]")
                    try:
                        if Path(log_file_path).exists():
                            with open(log_file_path, "r", encoding="utf-8", errors="ignore") as lf:
                                last_lines = "".join(lf.readlines()[-15:])
                                print("[red]Recent log output:[/red]")
                                print(f"[dim]{last_lines.strip()}[/dim]")
                    except Exception:
                        pass
                    print(f"[yellow]Please check the log file at {log_file_path} for more details.[/yellow]")
                    raise typer.Exit(1)
                    
                configure_windows_explorer_drive_label(str(mount_point_abs).rstrip("\\/") + "\\", label=project_slug)
                start_nfs_watcher(str(mount_point_abs), interval=30)
                print(f"[bold green][OK] NFS mount process spawned successfully (PID: {process.pid}).[/bold green]")
                print(f"[cyan]Use 'umount' or 'accli mount stop' to unmount the drive.[/cyan]")
            else:
                # Running as standard user and Task Scheduler is either not registered or failed
                print("[yellow]Notice: Task Scheduler gateway is not active. Falling back to dynamic UAC elevation...[/yellow]")
                print("[italic]A UAC administrator elevation prompt will appear shortly...[/italic]")
                
                # Formulate environment setup strings for the PowerShell subprocess
                env_setup = ""
                for k in ["ACCELERATOR_MOUNT", "ACC_ENDPOINT", "ACC_CAS_ENDPOINT", "ACC_TOKEN"]:
                    if k in env:
                        val = env[k].replace("'", "''")
                        env_setup += f"$env:{k}='{val}'; "
                
                # Force skip_auto_mount for the elevated daemon
                env_setup += "$env:HF_MOUNT_SKIP_AUTO_MOUNT='1'; "
                
                # Construct powershell command line with single quotes escaped
                ps_args_list = ", ".join(["'" + x.replace("'", "''") + "'" for x in args[1:]])
                ps_command = f"{env_setup}Start-Process -FilePath '{str(hf_mount_bin)}' -ArgumentList @({ps_args_list}) -Verb RunAs"
                
                ps_args = [
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                    ps_command
                ]
                
                elevate_res = subprocess.run(ps_args, capture_output=True, text=True, errors="replace")
                if elevate_res.returncode != 0:
                    print("[bold red][ERROR] Administrative elevation failed or was denied.[/bold red]")
                    print("[yellow]Tip: Please request your IT Administrator to run 'setup-nfs.ps1' to configure the passwordless Task Scheduler gateway.[/yellow]")
                    if elevate_res.stderr:
                        print(f"[red]{elevate_res.stderr.strip()}[/red]")
                    raise typer.Exit(1)
                    
                print("[cyan]Waiting for elevated NFS daemon to initialize...[/cyan]")
                if not wait_for_nfs_portmapper("127.0.0.1", 111, 15.0):
                    print("[bold red][ERROR] Timed out waiting for NFS daemon to bind to 127.0.0.1:111.[/bold red]")
                    raise typer.Exit(1)
                
                # Map the network drive in the CURRENT user session (so it is visible in Explorer)
                success, err_msg = map_windows_network_drive(mount_point_abs, 5, label=project_slug)
                if success:
                    start_nfs_watcher(str(mount_point_abs), interval=30)
                    print(f"[bold green][OK] NFS mount successfully mapped at [white]{mount_point_abs}[/white]![/bold green]")
                    print("[cyan]Use 'umount' or 'accli mount stop' to unmount the drive.[/cyan]")
                else:
                    print(f"[bold red][ERROR] NFS daemon spawned elevated, but failed to map drive {mount_point_abs} in user session.[/bold red]")
                    if err_msg:
                        print(f"[red]{err_msg}[/red]")
                    raise typer.Exit(1)
        except Exception as e:
            if isinstance(e, typer.Exit):
                raise e
            print(f"[bold red]ERROR: Failed to spawn Windows mount process: {e}[/bold red]")
            raise typer.Exit(1)

    else:
        # Unix FUSE / NFS Daemonizer Setup
        hf_mount_bin = mount_downloader.get_binary_path("hf-mount")
        if not hf_mount_bin.is_file():
            import shutil
            found_bin = shutil.which("hf-mount")
            if found_bin:
                hf_mount_bin = Path(found_bin)
            else:
                print("[bold red]ERROR: hf-mount binary not found in cache or system PATH.[/bold red]")
                raise typer.Exit(1)

        args = [str(hf_mount_bin), "start"]
        if fuse:
            args.append("--fuse")
            args.append("--advanced-writes")
        
        db_path = get_db_path()
        args.extend(["--token-file", db_path])
        args.extend(["--hub-endpoint", server_url])
        args.extend([mode, project_slug, str(mount_point_abs)])
        
        if overlay:
            args.append("--overlay")
        if read_only:
            args.append("--read-only")

        print(f"[bold cyan]Starting mount for project '[white]{project_slug}[/white]' at '[white]{mount_point_abs}[/white]'...[/bold cyan]")
        import subprocess
        try:
            result = subprocess.run(args, env=env, capture_output=True, text=True, errors="replace")
            if result.returncode == 0:
                print(f"[bold green][OK] Mount started successfully![/bold green]")
                if result.stdout:
                    print(result.stdout)
            else:
                print(f"[bold red][ERROR] Failed to start mount (exit code {result.returncode}):[/bold red]")
                if result.stderr:
                    print(f"[red]{result.stderr}[/red]")
                if result.stdout:
                    print(result.stdout)
                raise typer.Exit(result.returncode)
        except Exception as e:
            print(f"[bold red]ERROR: Failed to execute mount process: {e}[/bold red]")
            raise typer.Exit(1)


@mount_app.command("stop")
def mount_stop(
    mount_point: Annotated[Path, typer.Argument(help="Mount point of the daemon to stop.")] = None,
    binary_version: Annotated[str, typer.Option("--binary-version", "-b", help="Specific hf-mount release version to download.")] = mount_downloader.DEFAULT_VERSION,
):
    """
    Stop a running daemon.
    """
    from . import mount_downloader
    import platform
    import re
    
    sys_name = platform.system()
    
    # Resolve mount point
    if sys_name == "Windows":
        if mount_point is None:
            config_file = Path("C:/ProgramData/accli/mount_config.json")
            mount_point_abs = Path("W:")
            if config_file.is_file():
                try:
                    import json
                    cfg = json.loads(config_file.read_text(encoding="utf-8"))
                    if "mount_point" in cfg:
                        mount_point_abs = Path(cfg["mount_point"])
                except Exception:
                    pass
            print(f"[cyan]No mount point specified. Selected active mount point from config: [bold white]{mount_point_abs}[/bold white][/cyan]")
        else:
            mount_point_str = str(mount_point)
            if not re.match(r"^[a-zA-Z]:/?\\?$", mount_point_str):
                print(f"[bold red]ERROR: Invalid Windows drive letter provided: '{mount_point_str}'.[/bold red]")
                print(f"[yellow]On Windows, the mount point must be a valid drive letter (e.g., 'W:').[/yellow]")
                raise typer.Exit(1)
            
            mount_point_abs = Path(mount_point_str[0].upper() + ":")
            
            # Validate against active config to prevent stopping the wrong mount
            config_file = Path("C:/ProgramData/accli/mount_config.json")
            if config_file.is_file():
                try:
                    import json
                    cfg = json.loads(config_file.read_text(encoding="utf-8"))
                    if "mount_point" in cfg:
                        active_mount = Path(cfg["mount_point"])
                        if str(mount_point_abs).upper() != str(active_mount).upper():
                            print(f"[bold red]ERROR: You requested to stop '{mount_point_abs}', but the active daemon is mounted at '{active_mount}'.[/bold red]")
                            print(f"[yellow]To stop the server, please run: accli mount stop {active_mount}[/yellow]")
                            raise typer.Exit(1)
                except Exception as e:
                    if isinstance(e, typer.Exit) or type(e).__name__ == "Exit":
                        raise e
    else:
        if mount_point is None:
            try:
                project_slug = get_project_slug()
            except Exception:
                project_slug = None
            if not project_slug:
                print("[bold red]ERROR: Mount point not specified and active project slug could not be determined.[/bold red]")
                raise typer.Exit(1)
            mount_point_abs = Path.home() / "accelerator" / "mnt" / project_slug
            print(f"[cyan]No mount point specified. Selected default directory: [bold white]{mount_point_abs}[/bold white][/cyan]")
        else:
            mount_point_str = str(mount_point).strip()
            if sys_name == "Windows" and re.match(r"^[a-zA-Z]:?[\\/]*$", mount_point_str):
                mount_point_abs = Path(f"{mount_point_str[0].upper()}:")
            else:
                mount_point_abs = mount_point.resolve()

    if sys_name == "Windows":
        target_str = str(mount_point_abs).rstrip("\\/")
        if re.match(r"^[a-zA-Z]$", target_str):
            target_str += ":"
        print(f"[bold cyan]Stopping mount at '[white]{target_str}[/white]' on Windows...[/bold cyan]")
        import subprocess
        
        # Determine if current user is admin
        try:
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            is_admin = False

        # 0. Stop background NFS watcher
        stop_nfs_watcher(target_str)

        # 1. Unmap the network drive in the user session using net use
        # (Avoids sending RPC UMNT packet via umount.exe which causes kernel NFS redirector to queue stale UMNTs)
        # If the drive is mapped in Windows but the local NFS daemon has died (e.g., 72h task timeout),
        # Windows NFS kernel redirector (NfsRdr) with mtype=hard will block 'net use /delete' indefinitely
        # waiting for 127.0.0.1:111. Briefly revive the daemon so the kernel can complete the unmount cleanly.
        if is_windows_drive_mapped(target_str) and not is_nfs_daemon_running():
            try:
                subprocess.run(["schtasks", "/run", "/tn", "accli-mount-nfs"], capture_output=True, timeout=5)
                wait_for_nfs_portmapper("127.0.0.1", 111, 5.0)
            except Exception:
                pass
        res = None
        try:
            res = subprocess.run(["net", "use", target_str, "/delete", "/y"], capture_output=True, text=True, errors="replace", timeout=10)
        except subprocess.TimeoutExpired:
            cleanup_stuck_windows_mount_processes()
        if res is not None and res.returncode != 0:
            try:
                res = subprocess.run(["C:\\Windows\\System32\\umount.exe", "-f", target_str], capture_output=True, text=True, errors="replace", timeout=10)
            except subprocess.TimeoutExpired:
                cleanup_stuck_windows_mount_processes()
        for nfs_host in WINDOWS_NFS_LOOPBACK_HOSTS:
            try:
                subprocess.run(["net", "use", f"\\\\{nfs_host}\\!", "/delete", "/y"], capture_output=True, timeout=5)
            except subprocess.TimeoutExpired:
                cleanup_stuck_windows_mount_processes()

        cleanup_stuck_windows_mount_processes()

        # 2. Terminate the background daemon
        has_umount_task = False
        if not is_admin:
            try:
                task_check = subprocess.run(["schtasks", "/query", "/tn", "accli-umount-nfs"], capture_output=True, text=True, errors="replace")
                if task_check.returncode == 0:
                    has_umount_task = True
            except Exception:
                pass

        if has_umount_task:
            print("[cyan]Triggering elevated NFS daemon termination via Task Scheduler...[/cyan]")
            subprocess.run(["schtasks", "/run", "/tn", "accli-umount-nfs"], capture_output=True)
            # Poll for up to 5 seconds to ensure hf-mount-nfs.exe has fully terminated
            for _ in range(10):
                time.sleep(0.5)
                if not is_nfs_daemon_running():
                    break
            cleanup_stuck_windows_mount_processes()
            for _ in range(10):
                sched_check = subprocess.run(["schtasks", "/query", "/tn", "accli-mount-nfs"], capture_output=True, text=True, errors="replace")
                if not sched_check.stdout or "Running" not in sched_check.stdout:
                    break
                time.sleep(0.5)

            # Wait for accli-umount-nfs to finish restarting NfsRdr/NfsClnt
            for _ in range(16):
                umount_check = subprocess.run(["schtasks", "/query", "/tn", "accli-umount-nfs"], capture_output=True, text=True, errors="replace")
                clnt_check = subprocess.run(["sc.exe", "query", "NfsClnt"], capture_output=True, text=True, errors="replace")
                if (not umount_check.stdout or "Running" not in umount_check.stdout) and (clnt_check.stdout and "RUNNING" in clnt_check.stdout):
                    break
                time.sleep(0.5)

            # Wait until drive letter is released from Windows namespace
            for _ in range(10):
                if not is_windows_drive_mapped(target_str):
                    break
                time.sleep(0.3)
        else:
            # If admin or task scheduler gateway is not registered, stop/kill directly
            if is_admin:
                try:
                    subprocess.run(["schtasks", "/end", "/tn", "accli-mount-nfs"], capture_output=True)
                except Exception:
                    pass
                try:
                    escaped_mount_point = str(mount_point_abs).replace("'", "''")
                    kill_cmd = [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                        f"Get-CimInstance Win32_Process -Filter \"name='hf-mount-nfs.exe'\" | "
                        f"Where-Object {{ $_.CommandLine -like '*{escaped_mount_point}*' }} | "
                        f"ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}"
                    ]
                    subprocess.run(kill_cmd, capture_output=True)
                except Exception:
                    # Fallback to killing all instances if selective filter fails
                    subprocess.run(["taskkill", "/f", "/im", "hf-mount-nfs.exe"], capture_output=True)
            else:
                # Standard user with no task registered - need UAC to end task/kill process
                print("[yellow]Notice: Task Scheduler gateway is not active. Requesting UAC elevation to terminate daemon...[/yellow]")
                ps_command = (
                    "Start-Process powershell.exe -ArgumentList '-NoProfile -ExecutionPolicy Bypass -Command "
                    "\"Stop-ScheduledTask -TaskName accli-mount-nfs -ErrorAction SilentlyContinue; "
                    "Get-CimInstance Win32_Process -Filter \\\"name=''hf-mount-nfs.exe''\\\" | Stop-Process -Force -ErrorAction SilentlyContinue\"' "
                    "-Verb RunAs -Wait"
                )
                subprocess.run([
                    "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                    ps_command
                ], capture_output=True)
        
        if not is_windows_drive_mapped(target_str) or (res is not None and (res.returncode == 0 or (res.stdout and "successfully" in res.stdout) or (res.stderr and "successfully" in res.stderr))):
            _broadcast_windows_drive_change(target_str + "\\", arrival=False)
            print("[bold green][OK] Mount stopped successfully.[/bold green]")
            print("[cyan]Note: If mounting again, please allow a few seconds for the Windows NFS network cache to clear.[/cyan]")
        else:
            print("[yellow]Attempted to unmount. Please verify drive status manually using 'umount'.[/yellow]")
            if res is not None and res.stderr:
                print(f"[red]{res.stderr.strip()}[/red]")
        return

    # Ensure binaries are downloaded and cached (Unix)
    try:
        mount_downloader.ensure_binaries(version=binary_version)
    except Exception as e:
        print(f"[bold red]ERROR: Binary download/preparation failed: {e}[/bold red]")
        raise typer.Exit(1)

    hf_mount_bin = mount_downloader.get_binary_path("hf-mount")
    if not hf_mount_bin.is_file():
        import shutil
        found_bin = shutil.which("hf-mount")
        if found_bin:
            hf_mount_bin = Path(found_bin)
        else:
            print("[bold red]ERROR: hf-mount binary not found in cache or system PATH.[/bold red]")
            raise typer.Exit(1)

    args = [str(hf_mount_bin), "stop", str(mount_point_abs)]

    print(f"[bold cyan]Stopping mount at '[white]{mount_point_abs}[/white]'...[/bold cyan]")
    
    import subprocess
    try:
        result = subprocess.run(args, capture_output=True, text=True, errors="replace")
        if result.returncode == 0:
            print(f"[bold green][OK] Mount stopped successfully.[/bold green]")
        else:
            print(f"[bold red][ERROR] Failed to stop mount (exit code {result.returncode}):[/bold red]")
            if result.stderr:
                print(f"[red]{result.stderr}[/red]")
            raise typer.Exit(result.returncode)
    except Exception as e:
        print(f"[bold red]ERROR: Failed to execute stop process: {e}[/bold red]")
        raise typer.Exit(1)


@mount_app.command("status")
def mount_status(
    binary_version: Annotated[str, typer.Option("--binary-version", "-b", help="Specific hf-mount release version to download.")] = mount_downloader.DEFAULT_VERSION,
):
    """
    List all running mount daemons.
    """
    from . import mount_downloader
    import platform
    
    sys_name = platform.system()

    if sys_name == "Windows":
        import subprocess
        print("[bold cyan]Active NFS mounts on Windows:[/bold cyan]")
        try:
            # Windows 'mount' command lists active NFS mounts
            result = None
            if is_nfs_daemon_running():
                try:
                    result = subprocess.run(["mount"], capture_output=True, text=True, errors="replace", timeout=5)
                except subprocess.TimeoutExpired:
                    cleanup_stuck_windows_mount_processes()
            if result is not None and result.returncode == 0 and result.stdout and result.stdout.strip():
                print(result.stdout)
            else:
                # Check tasklist for active daemon process
                if is_nfs_daemon_running():
                    print("[cyan]hf-mount-nfs.exe process is running in the background.[/cyan]")
                else:
                    print("[cyan]No running mounts found.[/cyan]")
        except Exception as e:
            print(f"[red]Could not retrieve mount status: {e}[/red]")
        return

    # Ensure binaries are downloaded and cached (Unix)
    try:
        mount_downloader.ensure_binaries(version=binary_version)
    except Exception as e:
        print(f"[bold red]ERROR: Binary download/preparation failed: {e}[/bold red]")
        raise typer.Exit(1)

    hf_mount_bin = mount_downloader.get_binary_path("hf-mount")
    if not hf_mount_bin.is_file():
        import shutil
        found_bin = shutil.which("hf-mount")
        if found_bin:
            hf_mount_bin = Path(found_bin)
        else:
            print("[bold red]ERROR: hf-mount binary not found in cache or system PATH.[/bold red]")
            raise typer.Exit(1)

    args = [str(hf_mount_bin), "status"]

    import subprocess
    active_mounts = []

    # 1. Query hf-mount status directly
    try:
        result = subprocess.run(args, capture_output=True, text=True, errors="replace")
        if result.returncode == 0 and result.stdout:
            stdout = result.stdout.strip()
            if stdout:
                for line in stdout.splitlines():
                    if line.strip():
                        active_mounts.append(line.strip())
    except Exception:
        pass

    # 2. Fallback: parse system mount table on Linux to find localhost NFS or FUSE hf-mounts
    if not active_mounts and platform.system() == "Linux":
        try:
            if os.path.exists("/proc/mounts"):
                with open("/proc/mounts", "r") as f:
                    for line in f:
                        parts = line.strip().split()
                        if len(parts) >= 3:
                            dev, mnt_point, fstype = parts[0], parts[1], parts[2]
                            is_nfs_localhost = (fstype == "nfs" and dev.startswith("127.0.0.1:"))
                            is_fuse_hf = ("hf-mount" in dev or "hf-mount" in fstype)
                            if is_nfs_localhost or is_fuse_hf:
                                active_mounts.append(f"{mnt_point}   ({fstype} via {dev})")
        except Exception:
            pass

    if not active_mounts:
        print("[cyan]No running mounts found.[/cyan]")
    else:
        print("[bold cyan]Active Mounts:[/bold cyan]")
        for m in active_mounts:
            print(m)

