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
from . import windows_mount
from . import windows_winfsp
from .windows_mount import (
    cleanup_stuck_windows_mount_processes,
    is_nfs_daemon_running,
    is_windows_drive_mapped,
    map_windows_network_drive,
    stop_nfs_watcher,
)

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


def _resolve_hf_mount_binary(binary_name: str) -> Path:
    """Locate a downloaded hf-mount binary in the accli cache or fall back to PATH."""
    import shutil

    bin_path = mount_downloader.get_binary_path(binary_name)
    if bin_path.is_file():
        return bin_path
    found_bin = shutil.which(binary_name)
    if found_bin:
        return Path(found_bin)
    print(f"[bold red]ERROR: {binary_name} binary not found in cache or system PATH.[/bold red]")
    raise typer.Exit(1)


def enable_windows_nfs_features():
    """Automatically check and enable Windows Client for NFS features, registry key, and Task Scheduler gateway if needed."""
    windows_mount.enable_windows_nfs_features(
        get_server_url(),
        refresh_storage_cert_if_due,
        require_storage_cert,
    )


@mount_app.command("start", epilog=AGENT_COMMAND_NOTE)
def mount_start(
    project_slug: Annotated[str, typer.Argument(help="Unique Accelerator project slug, bucket, or repository ID.")],
    mount_point: Annotated[Path, typer.Argument(help="Local directory path where the filesystem will be mounted. (Defaults: W: or first available drive on Windows, ~/accelerator/mnt/<project_slug> on Unix/Linux).")] = None,
    mode: Annotated[str, typer.Option("--mode", "-m", help="Mounting mode: 'bucket' (read-write, default) or 'repo' (read-only).")] = "bucket",
    fuse: Annotated[Optional[bool], typer.Option("--fuse/--nfs", "-f", help="Use FUSE/WinFsp backend (default on Windows) or NFS backend (default on Unix/macOS).")] = None,
    overlay: Annotated[bool, typer.Option("--overlay", "-o", help="Enable overlay mode (local writes only, remote read-only).")] = False,
    read_only: Annotated[bool, typer.Option("--read-only", "-r", help="Force read-only mount.")] = False,
    binary_version: Annotated[str, typer.Option("--binary-version", "-b", help="Specific hf-mount release version to download.")] = mount_downloader.DEFAULT_VERSION,
):
    """
    Start a mount as a background daemon.

    Mounting always needs the IIASA storage certificate, because a mount keeps running when the computer moves onto the IIASA network.
    """
    import platform
    import subprocess

    sys_name = platform.system()
    use_fuse = (sys_name == "Windows") if fuse is None else fuse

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

    # On Windows, refuse to start a second mount BEFORE downloading/replacing binaries
    # (otherwise replacing a running hf-mount-winfsp.exe can fail and mis-trigger fallback).
    if sys_name == "Windows":
        if windows_winfsp.is_winfsp_mount_running():
            windows_winfsp.resolve_winfsp_start_mount_point(mount_point)
        elif not use_fuse and windows_mount.is_nfs_daemon_running():
            windows_mount.resolve_windows_start_mount_point(mount_point)

    # Ensure binaries are downloaded and cached.
    # If the user did not explicitly pass --fuse/--nfs on Windows and the requested version does
    # not publish hf-mount-winfsp (HTTP 404, e.g. older -b v0.14.0), fall back cleanly to NFS.
    try:
        mount_downloader.ensure_binaries(version=binary_version, use_fuse=use_fuse)
    except mount_downloader.BinaryAssetNotFoundError as e:
        if sys_name == "Windows" and fuse is None and use_fuse:
            print(
                f"[yellow]WinFsp binary is not available for version '{binary_version}' ({e}). "
                "Falling back to Windows NFS backend (pass --nfs to silence).[/yellow]"
            )
            use_fuse = False
            try:
                mount_downloader.ensure_binaries(version=binary_version, use_fuse=False)
            except typer.Exit:
                raise
            except Exception as nfs_err:
                print(f"[bold red]ERROR: Binary download/preparation failed: {nfs_err}[/bold red]")
                raise typer.Exit(1)
        else:
            print(f"[bold red]ERROR: Binary download/preparation failed: {e}[/bold red]")
            raise typer.Exit(1)
    except typer.Exit:
        raise
    except Exception as e:
        print(f"[bold red]ERROR: Binary download/preparation failed: {e}[/bold red]")
        raise typer.Exit(1)

    # Standardize mount_point and handle defaults / auto-selection
    if sys_name == "Windows" and use_fuse:
        windows_winfsp.ensure_winfsp_installed()
        mount_point_abs = windows_winfsp.resolve_winfsp_start_mount_point(mount_point)
    elif sys_name == "Windows":
        mount_point_abs = windows_mount.resolve_windows_start_mount_point(mount_point)
    else:
        if mount_point is None:
            mnt_dir = Path.home() / "accelerator" / "mnt" / project_slug
            mnt_dir.mkdir(parents=True, exist_ok=True)
            mount_point_abs = mnt_dir.resolve()
            print(f"[cyan]No mount point specified. Selected default directory: [bold white]{mount_point_abs}[/bold white][/cyan]")
        else:
            mount_point_abs = mount_point.resolve()

    # Reads from a mount may go directly to IIASA's internal storage, now or after the computer
    # moves onto the IIASA network, so a mount always needs the certificate.
    # On Windows NFS, run enable_windows_nfs_features() BEFORE creating C:\ProgramData\accli\cache
    # so ProgramData ACLs are configured first for non-admin users.
    if sys_name == "Windows" and not use_fuse:
        enable_windows_nfs_features()
    else:
        require_storage_cert(server_url, always=True)

    # Construct environment
    env = os.environ.copy()
    env["ACCELERATOR_MOUNT"] = "1"
    env["ACC_ENDPOINT"] = server_url
    env["ACC_CAS_ENDPOINT"] = f"{server_url.rstrip('/')}/api/xet-cas"
    env["ACC_TOKEN"] = token
    cache_base = xet_cache.cache_base_dir()
    server_xet_cache_dir = xet_cache.xet_cache_dir(server_url)
    server_xet_cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_base / "hf-mount").mkdir(parents=True, exist_ok=True)
    env["HF_XET_CACHE"] = str(server_xet_cache_dir)
    env["HF_HOME"] = str(cache_base)
    env["XDG_CACHE_HOME"] = str(cache_base)

    if sys_name == "Windows" and use_fuse:
        hf_mount_bin = _resolve_hf_mount_binary("hf-mount-winfsp")
        windows_winfsp.start_windows_winfsp_mount(
            project_slug=project_slug,
            mount_point_abs=mount_point_abs,
            mode=mode,
            overlay=overlay,
            read_only=read_only,
            server_url=server_url,
            db_path=os.path.normpath(get_db_path()),
            cache_base=cache_base,
            hf_mount_bin=hf_mount_bin,
            env=env,
        )
        return

    if sys_name == "Windows":
        hf_mount_bin = _resolve_hf_mount_binary("hf-mount-nfs")
        windows_mount.start_windows_mount(
            project_slug=project_slug,
            mount_point_abs=mount_point_abs,
            mode=mode,
            overlay=overlay,
            read_only=read_only,
            server_url=server_url,
            token=token,
            db_path=os.path.normpath(get_db_path()),
            cache_base=cache_base,
            server_xet_cache_dir=server_xet_cache_dir,
            hf_mount_bin=hf_mount_bin,
            env=env,
        )
        return

    # Unix FUSE / NFS Daemonizer Setup
    hf_mount_bin = _resolve_hf_mount_binary("hf-mount")
    args = [str(hf_mount_bin), "start"]
    if use_fuse:
        args.extend(["--fuse", "--advanced-writes"])

    args.extend(["--token-file", get_db_path(), "--hub-endpoint", server_url, mode, project_slug, str(mount_point_abs)])
    if overlay:
        args.append("--overlay")
    if read_only:
        args.append("--read-only")

    print(f"[bold cyan]Starting mount for project '[white]{project_slug}[/white]' at '[white]{mount_point_abs}[/white]'...[/bold cyan]")
    try:
        result = subprocess.run(args, env=env, capture_output=True, text=True, errors="replace")
        if result.returncode == 0:
            print("[bold green][OK] Mount started successfully![/bold green]")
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
        if isinstance(e, typer.Exit):
            raise e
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
    import platform
    import subprocess

    sys_name = platform.system()

    if sys_name == "Windows":
        if windows_winfsp.stop_windows_winfsp_mount(mount_point):
            return
        mount_point_abs = windows_mount.resolve_windows_stop_mount_point(mount_point)
        windows_mount.stop_windows_mount(mount_point_abs)
        return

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
        mount_point_abs = mount_point.resolve()

    # Ensure binaries are downloaded and cached (Unix)
    try:
        mount_downloader.ensure_binaries(version=binary_version)
    except Exception as e:
        print(f"[bold red]ERROR: Binary download/preparation failed: {e}[/bold red]")
        raise typer.Exit(1)

    hf_mount_bin = _resolve_hf_mount_binary("hf-mount")
    args = [str(hf_mount_bin), "stop", str(mount_point_abs)]

    print(f"[bold cyan]Stopping mount at '[white]{mount_point_abs}[/white]'...[/bold cyan]")
    try:
        result = subprocess.run(args, capture_output=True, text=True, errors="replace")
        if result.returncode == 0:
            print("[bold green][OK] Mount stopped successfully.[/bold green]")
        else:
            print(f"[bold red][ERROR] Failed to stop mount (exit code {result.returncode}):[/bold red]")
            if result.stderr:
                print(f"[red]{result.stderr}[/red]")
            raise typer.Exit(result.returncode)
    except Exception as e:
        if isinstance(e, typer.Exit):
            raise e
        print(f"[bold red]ERROR: Failed to execute stop process: {e}[/bold red]")
        raise typer.Exit(1)


@mount_app.command("status")
def mount_status(
    binary_version: Annotated[str, typer.Option("--binary-version", "-b", help="Specific hf-mount release version to download.")] = mount_downloader.DEFAULT_VERSION,
):
    """
    List all running mount daemons.
    """
    import platform
    import subprocess

    sys_name = platform.system()
    if sys_name == "Windows":
        winfsp_active = windows_winfsp.print_windows_winfsp_status()
        if not winfsp_active or windows_mount.is_nfs_daemon_running():
            windows_mount.print_windows_mount_status()
        return

    # Ensure binaries are downloaded and cached (Unix)
    try:
        mount_downloader.ensure_binaries(version=binary_version)
    except Exception as e:
        print(f"[bold red]ERROR: Binary download/preparation failed: {e}[/bold red]")
        raise typer.Exit(1)

    hf_mount_bin = _resolve_hf_mount_binary("hf-mount")
    args = [str(hf_mount_bin), "status"]
    active_mounts = []

    # 1. Query hf-mount status directly
    try:
        result = subprocess.run(args, capture_output=True, text=True, errors="replace")
        if result.returncode == 0 and result.stdout:
            for line in result.stdout.strip().splitlines():
                if line.strip():
                    active_mounts.append(line.strip())
    except Exception:
        pass

    # 2. Fallback: parse system mount table on Linux to find localhost NFS or FUSE hf-mounts
    if not active_mounts and sys_name == "Linux":
        try:
            if os.path.exists("/proc/mounts"):
                with open("/proc/mounts", "r") as f:
                    for line in f:
                        parts = line.strip().split()
                        if len(parts) >= 3:
                            dev, mnt_point, fstype = parts[0], parts[1], parts[2]
                            is_nfs_localhost = fstype == "nfs" and dev.startswith("127.0.0.1:")
                            is_fuse_hf = "hf-mount" in dev or "hf-mount" in fstype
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

