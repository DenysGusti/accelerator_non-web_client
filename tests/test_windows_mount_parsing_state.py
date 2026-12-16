"""Pure rules: naming, parsing of Windows strings, and drive-state classification."""

import unittest

from accli.windows_mount import constants, parsing
from accli.windows_mount.parsing import PersistentMapping
from accli.windows_mount.state import DriveObservation, DriveState, classify

from fake_windows import OTHER_SESSION, SESSION, nfs_target

TABLE_HEADER = "Local    Remote                                 Properties\n" + "-" * 79 + "\n"


class TestParsing(unittest.TestCase):
    def test_names_and_hosts(self):
        # Must match hf-mount's src/nfs.rs (FNV-1a), case-insensitively, with the last octet >= 2.
        self.assertEqual(parsing.loopback_host_for("W:"), "127.228.63.71")
        self.assertEqual(parsing.loopback_host_for("w:"), "127.228.63.71")
        for mount_point in ("X:", "Z:", "C:\\mnt\\project"):
            host = parsing.loopback_host_for(mount_point)
            self.assertTrue(parsing.is_loopback_nfs_host(host) and int(host.rsplit(".", 1)[1]) >= 2, host)

        for value in ("w", "W:", "W:\\", " w:/ "):
            self.assertEqual((parsing.normalize_drive_letter(value), parsing.drive_spec(value)), ("W", "W:"), value)
        for value in ("", "WX", "1:", "Ä:", "C:\\mnt"):
            self.assertIsNone(parsing.normalize_drive_letter(value), value)

        for host, expected in [
            ("127.0.0.1", True), ("localhost", True), ("LOCALHOST.", True), (" 127.255.255.255 ", True),
            ("128.0.0.1", False), ("127.0.0.256", False), ("fileserver.corp", False), ("::1", False),
        ]:
            self.assertEqual(parsing.is_loopback_nfs_host(host), expected, host)

        self.assertEqual(parsing.parse_unc_share_host(parsing.unc_share("127.0.0.1") + "\\"), "127.0.0.1")
        self.assertIsNone(parsing.parse_unc_share_host("\\\\127.0.0.1\\export"))
        self.assertEqual(parsing.mountpoints2_subkeys("127.0.0.1"), ("##127.0.0.1#!", "##127.0.0.1#!#"))
        self.assertEqual(parsing.mountpoints2_host("##127.0.0.1#!#"), "127.0.0.1")
        self.assertIsNone(parsing.mountpoints2_host("##hdrive#home$#u141"))

    def test_persistent_entries_are_accli_only_for_loopback_nfs_network(self):
        for remote, provider, expected in [
            ("\\\\127.0.0.1\\!", "NFS Network", True),
            ("\\\\127.228.63.71\\!\\", "nfs network", True),
            ("\\\\127.0.0.1\\!", "Microsoft Windows Network", False),
            ("\\\\fileserver\\!", "NFS Network", False),
            ("\\\\127.0.0.1\\export", "NFS Network", False),
            ("", "", False),
        ]:
            self.assertEqual(PersistentMapping(remote, provider).is_accli_loopback_nfs, expected, (remote, provider))

    def test_dos_targets_parse_and_belong_to_one_letter_and_logon_session(self):
        own = parsing.parse_mrxnfs_target(nfs_target("W", "127.0.0.1"))
        self.assertEqual((own.host, own.letter, own.session_id, own.is_accli_loopback), ("127.0.0.1", "W", SESSION, True))
        for not_nfs in ("\\Device\\LanmanRedirector\\;H:000000000ca79b57\\srv\\home", nfs_target("W", "127.0.0.1")[:-1] + "export"):
            self.assertIsNone(parsing.parse_mrxnfs_target(not_nfs))
        self.assertFalse(parsing.parse_mrxnfs_target(nfs_target("Z", "fileserver.corp")).is_accli_loopback)

        self.assertTrue(own.belongs_to("w", SESSION.upper()))
        self.assertFalse(own.belongs_to("X", SESSION))
        # Mirrored into the other token by EnableLinkedConnections: not ours.
        self.assertFalse(parsing.parse_mrxnfs_target(nfs_target("W", "127.0.0.1", OTHER_SESSION)).belongs_to("W", SESSION))
        # Unknown session or prefix format: let the NFS client table decide.
        self.assertTrue(own.belongs_to("W", None))
        self.assertTrue(parsing.parse_mrxnfs_target("\\Device\\MRxNfs\\;legacy\\127.0.0.1\\!").belongs_to("W", SESSION))

    def test_nfs_client_table(self):
        for output, expected in [
            (TABLE_HEADER + "W:       \\\\127.0.0.1\\!     UID=0, GID=0\nx:       \\\\127.1.2.3\\!\n", {"W", "X"}),
            (TABLE_HEADER, set()),
            ("Local Remote\n" + "-" * 20 + "\nW:\n     \\\\127.0.0.1\\!\n", {"W"}),  # wrapped remote column
            ("Unexpected output\n", None),  # unknown, never "no mounts"
            ("", None),
        ]:
            self.assertEqual(parsing.parse_nfs_client_mounts(output), expected, output)

    def test_soft_mount_budget_outlasts_hf_mount_read_fetch_timeout(self):
        self.assertLessEqual(constants.NFS_MOUNT_SOFT_TIMEOUT_SECS, 10, "Windows caps a new mount at 10 s per try")
        self.assertLessEqual(constants.NFS_MOUNT_RETRIES, 10, "soft mounts allow 1-10 retries")
        self.assertGreater(constants.NFS_MOUNT_RPC_BUDGET_SECS, 30, "hf-mount's read_fetch_timeout")
        self.assertGreater(constants.NFS_MOUNT_CMD_TIMEOUT_SECS, constants.NFS_MOUNT_RPC_BUDGET_SECS)


class TestClassify(unittest.TestCase):
    def test_matrix(self):
        loopback = parsing.parse_mrxnfs_target(nfs_target("W", "127.0.0.1"))
        accli_entry = PersistentMapping("\\\\127.0.0.1\\!", "NFS Network")
        smb_entry = PersistentMapping("\\\\srv\\share", "Microsoft Windows Network")

        def obs(present=False, target=None, persistent=None, mirrored=False):
            return DriveObservation(letter="W", present=present, loopback_target=target, persistent=persistent, mirrored=mirrored)

        for observation, nfs_mounts, expected in [
            (obs(), None, DriveState.FREE),
            (obs(persistent=accli_entry), None, DriveState.STALE),
            (obs(persistent=smb_entry), None, DriveState.FOREIGN),
            (obs(present=True), None, DriveState.FOREIGN),
            (obs(present=True, target=loopback), {"W"}, DriveState.LIVE),
            (obs(present=True, target=loopback), {"X"}, DriveState.ORPHANED),
            (obs(present=True, target=loopback), None, DriveState.LIVE),  # table unknown: never guess
            (obs(present=True, persistent=accli_entry), set(), DriveState.LIVE),
            (obs(present=True, mirrored=True), set(), DriveState.LIVE),  # other session's link: accli's
        ]:
            self.assertIs(classify(observation, nfs_mounts), expected, (observation, nfs_mounts))
        self.assertEqual({s for s in DriveState if s.is_available}, {DriveState.FREE, DriveState.STALE})


if __name__ == "__main__":
    unittest.main()
