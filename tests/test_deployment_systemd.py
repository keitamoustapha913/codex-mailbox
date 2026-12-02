from unittest import TestCase
from unittest.mock import patch

from deployment_host import MaintenanceError
from deployment_systemd import desktop


class DesktopTests(TestCase):
    def setUp(self):
        import os
        self.uid = str(os.getuid())
        self.session = {"Id": "2", "User": self.uid, "Active": "yes", "State": "active",
                        "Class": "user", "Remote": "no", "Type": "wayland", "Leader": str(os.getpid())}
        self.unit = f"user@{self.uid}.service"
        self.group = f"/user.slice/user-{self.uid}.slice/{self.unit}"
        self.bus_state = "running"
        self.manager = {"MainPID": str(os.getpid()), "ControlGroup": self.group, "ActiveState": "active",
                        "InvocationID": "a" * 32}

    def run_query(self, command, *args):
        if (command, *args) == ("systemctl", "--user", "show", "--property=SystemState", "--value"):
            return self.bus_state
        if args[0] == "show-user":
            fields = {"Display": "2", "State": "active", "Service": self.unit}
        elif args[0] == "show-session":
            fields = self.session
        else:
            fields = self.manager
        return "\n".join(f"{key}={value}" for key, value in fields.items())

    def test_pins_active_desktop_and_manager_in_init_scope(self):
        with patch("deployment_systemd.cgroup", return_value=self.group + "/init.scope"):
            evidence = desktop(self.run_query)
            self.assertEqual(evidence["group"], self.group)
            self.assertEqual(evidence["session"], "2")
            self.assertEqual(evidence["invocation"], "a" * 32)
            self.assertTrue(evidence["boot"])

    def test_inactive_session_blocks_new_maintenance_but_pinned_recovery_can_continue(self):
        self.session.update({"Active": "no", "State": "online"})
        with patch("deployment_systemd.cgroup", return_value=self.group + "/init.scope"):
            with self.assertRaisesRegex(MaintenanceError, "active_desktop_required"):
                desktop(self.run_query)
            self.assertEqual(desktop(self.run_query, require_active=False)["session"], "2")

    def test_wrong_manager_cgroup_rejected(self):
        with patch("deployment_systemd.cgroup", return_value="/system.slice/other.service"):
            with self.assertRaisesRegex(MaintenanceError, "unverified_user_manager_identity"):
                desktop(self.run_query)

    def test_failed_launcher_can_degrade_manager_without_blocking_rollback_launch(self):
        self.bus_state = "degraded"
        with patch("deployment_systemd.cgroup", return_value=self.group + "/init.scope"):
            with self.assertRaisesRegex(MaintenanceError, "user_manager_unavailable"):
                desktop(self.run_query)
            self.assertEqual(desktop(self.run_query, require_active=False)["group"], self.group)
