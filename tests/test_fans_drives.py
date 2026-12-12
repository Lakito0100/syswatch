"""Fan speed (hwmon) and per-drive SSD health (sysfs + UDisks2) against a
simulated /sys tree and a fake UDisks2 — no real hardware, no root."""

import os
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

import fakehw
import helpers  # noqa: F401
import syswatch_drives as drives
import syswatch_sensors as sensors


class _TreeCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        p = mock.patch.object(sensors, "SYS_ROOT", self.root)
        p.start()
        self.addCleanup(p.stop)
        drives._udisks_cache = None
        self.addCleanup(setattr, drives, "_udisks_cache", None)
        # Nothing here may count as a collector error.
        sensors._recent_errors.clear()
        self.addCleanup(lambda: self.assertFalse(sensors.has_recent_errors()))

    def use_udisks(self, fake):
        p = mock.patch.object(drives, "busctl", fake)
        p.start()
        self.addCleanup(p.stop)
        return fake


class FanTests(_TreeCase):
    def test_no_hwmon_at_all(self):
        self.assertEqual(sensors.fans(), [])
        self.assertEqual(sensors.fan_summary(), (None, None))

    def test_hwmon_without_fans(self):
        fakehw.add_hwmon(self.root, 0, "cpu_thermal", {"temp1_input": 50000})
        self.assertEqual(sensors.fans(), [])

    def test_pi5_cooling_fan_idle(self):
        # Pi 5 fan header: pwm-fan driver, stopped when cool.
        fakehw.add_hwmon(self.root, 3, "pwmfan", {"fan1_input": 0, "pwm1": 0})
        (fan,) = sensors.fans()
        self.assertEqual((fan["rpm"], fan["pwm_pct"], fan["name"]), (0, 0, ""))
        self.assertEqual(sensors.fan_text(fan), "0 rpm (idle) · 0%")
        self.assertEqual(sensors.fan_summary(), (0, 0))

    def test_pwm_scaled_and_missing_pwm(self):
        fakehw.add_hwmon(self.root, 7, "thinkpad",
                         {"fan1_input": 2473, "fan2_input": 2196, "pwm1": 128})
        f1, f2 = sensors.fans()
        self.assertEqual((f1["name"], f1["rpm"], f1["pwm_pct"]), ("1", 2473, 50))
        self.assertEqual((f2["name"], f2["rpm"], f2["pwm_pct"]), ("2", 2196, None))
        self.assertEqual(sensors.fan_text(f2), "2196 rpm")
        self.assertEqual(sensors.fan_summary(), (2473, 50))

    def test_labels_and_clashing_names_across_chips(self):
        fakehw.add_hwmon(self.root, 2, "nct6775", {"fan1_input": 900, "fan2_input": 0})
        fakehw.add_hwmon(self.root, 10, "amdgpu", {"fan1_input": 1500, "fan1_label": "gpu",
                                                   "pwm1": 255})
        fakehw.add_hwmon(self.root, 11, "it87", {"fan1_input": 700})
        names = [f["name"] for f in sensors.fans()]
        # hwmon10 sorts after hwmon2 (natural order, not "10" < "2").
        self.assertEqual(names, ["nct6775 1", "2", "gpu", "it87 1"])

    def test_unreadable_and_bogus_files_are_skipped_quietly(self):
        hw = fakehw.add_hwmon(self.root, 1, "x", {"fan1_input": 1200, "fan2_input": "junk",
                                                 "pwm1": 999, "fan4_input": -5})
        os.makedirs(os.path.join(hw, "fan3_input"))  # read → IsADirectoryError
        if os.geteuid() != 0:
            fakehw.add_hwmon(self.root, 2, "y", {"fan1_input": 800})
            os.chmod(os.path.join(self.root, "class/hwmon/hwmon2/fan1_input"), 0)
        fans = sensors.fans()
        self.assertEqual([(f["rpm"], f["pwm_pct"]) for f in fans], [(1200, None)])


class DriveSysfsTests(_TreeCase):
    def setUp(self):
        super().setUp()
        self.use_udisks(fakehw.FakeUDisks({}, deny_objects=True))  # UDisks2 absent

    def test_nothing_found(self):
        self.assertEqual(drives.drive_health(), [])
        self.assertEqual(drives.health_summary([]), (None, None))

    def test_nvme_without_udisks_has_sysfs_values_only(self):
        fakehw.add_nvme(self.root, 0, "Samsung SSD 980", "S123", temps={
            "temp1_input": 41850, "temp1_label": "Composite", "temp1_max": 81850,
            "temp1_crit": 84850, "temp1_alarm": 0,
            "temp2_input": 50000, "temp2_max": 65261850})
        (d,) = drives.drive_health()
        self.assertEqual((d["block"], d["model"], d["firmware"]), ("nvme0n1", "Samsung SSD 980", "FW1"))
        self.assertEqual((d["temp"], d["temp_max"], d["temp_crit"]), (41.9, 81.8, 84.8))
        self.assertIsNone(d["health"])
        self.assertNotIn("percent_used", d)
        self.assertEqual(drives.health_summary([d]), (None, None))
        labels = [f[0] for f in drives.detail_fields(d, str)]
        self.assertEqual(labels, ["temp"])

    def test_nvme_temperature_alarm_is_a_warning(self):
        fakehw.add_nvme(self.root, 0, "Hot", "S1", temps={
            "temp1_input": 86000, "temp1_crit": 84850, "temp1_alarm": 1})
        (d,) = drives.drive_health()
        self.assertEqual((d["health"], d["reasons"]), ("WARNING", ["temperature alarm"]))
        self.assertEqual(drives.health_summary([d]), (None, 1))

    def test_nvme_without_hwmon_or_namespace(self):
        os.makedirs(os.path.join(self.root, "class/nvme/nvme0"))
        (d,) = drives.drive_health()
        self.assertEqual((d["name"], d["block"], d["temp"], d["health"]),
                         ("nvme0", None, None, None))

    def test_sd_card_and_sata_drivetemp(self):
        fakehw.add_block(self.root, "mmcblk0", mmc_name="SL16G",
                         partitions=("mmcblk0p1", "mmcblk0p2"))
        fakehw.add_block(self.root, "mmcblk0boot0")
        fakehw.add_block(self.root, "sda", model="CT500MX500SSD1")
        fakehw.add_drivetemp(self.root, 4, "sda", 35000)
        for virt in ("loop0", "zram0", "dm-0"):
            fakehw.add_block(self.root, virt)
        found = drives.drive_health()
        self.assertEqual([(d["name"], d["kind"]) for d in found],
                         [("sda", "sata"), ("mmcblk0", "mmc")])
        sda, sd = found
        self.assertEqual((sda["temp"], sda["temp_max"], sda["health"]), (35.0, 70.0, None))
        self.assertEqual((sd["model"], sd["temp"], sd["health"]), ("SL16G", None, None))
        self.assertEqual(drives.detail_fields(sd, str), [])


class DriveUDisksTests(_TreeCase):
    def setUp(self):
        super().setUp()
        fakehw.add_nvme(self.root, 0, "Good", "SER0", temps={
            "temp1_input": 40000, "temp1_label": "Composite"})
        fakehw.add_nvme(self.root, 1, "Worn", "SER1")  # no hwmon: temp from UDisks2
        fakehw.add_block(self.root, "sda", model="SATA SSD")
        fakehw.add_block(self.root, "sdb", model="USB stick", removable=1)
        fakehw.add_block(self.root, "mmcblk0", mmc_name="SD")

    def _fake(self, **kw):
        return fakehw.FakeUDisks({
            "nvme0n1": fakehw.nvme_drive("SER0", used=3, written=5 * 10**12),
            "nvme1n1": fakehw.nvme_drive("SER1", used=97, spare=5, thresh=10,
                                         warning=["spare"], media=2, temp_k=330),
            "sda":     fakehw.ata_drive("ATA0", attrs_failing=1),
            "sdb":     fakehw.plain_drive("USB0"),
            "mmcblk0": fakehw.plain_drive("SD0"),
        }, **kw)

    def test_full_health(self):
        fake = self.use_udisks(self._fake())
        nv0, nv1, sda, sdb, sd = drives.drive_health()
        self.assertEqual((nv0["health"], nv0["percent_used"], nv0["avail_spare"],
                          nv0["spare_thresh"], nv0["power_on_hours"], nv0["data_written"]),
                         ("OK", 3, 100, 10, 1234, 5 * 10**12))
        # Live sysfs temperature wins over UDisks2's; thresholds from UDisks2.
        self.assertEqual((nv0["temp"], nv0["temp_max"], nv0["temp_crit"]), (40.0, 83.9, 84.9))
        self.assertEqual(nv1["health"], "WARNING")
        self.assertEqual(nv1["reasons"], ["critical warning: spare", "spare below threshold"])
        self.assertEqual(nv1["temp"], 56.9)
        self.assertEqual(sda["health"], "WARNING")
        self.assertEqual(sda["reasons"], ["1 SMART attribute(s) failing"])
        self.assertEqual((sda["power_on_hours"], sda["temp"]), (500, 35.0))
        self.assertIsNone(sdb["health"])
        self.assertIsNone(sd["health"])
        self.assertEqual(drives.health_summary([nv0, nv1, sda, sdb, sd]), (97, 1))
        lv = {lbl: lvl for lbl, _txt, lvl in drives.detail_fields(nv1, str)}
        self.assertEqual((lv["used"], lv["spare"], lv["media errors"]), ("warn", "crit", "crit"))
        # One GetManagedObjects + one SmartGetAttributes per NVMe drive.
        self.assertEqual(len(fake.calls), 3)

    def test_cached_between_refreshes(self):
        fake = self.use_udisks(self._fake())
        drives.drive_health()
        drives.drive_health()
        self.assertEqual(len(fake.calls), 3)
        with mock.patch.object(drives.time, "monotonic",
                               return_value=drives.time.monotonic() + drives.UDISKS_TTL + 1):
            drives.drive_health()
        self.assertEqual(len(fake.calls), 6)

    def test_smart_attributes_denied_keeps_controller_properties(self):
        self.use_udisks(self._fake(deny_attrs=True))
        nv0 = drives.drive_health()[0]
        self.assertEqual((nv0["health"], nv0["power_on_hours"]), ("OK", 1234))
        self.assertNotIn("percent_used", nv0)
        self.assertEqual(drives.health_summary([nv0]), (None, 0))

    def test_udisks_denied_falls_back_to_sysfs(self):
        self.use_udisks(self._fake(deny_objects=True))
        nv0, nv1, sda, _sdb, _sd = drives.drive_health()
        self.assertEqual((nv0["temp"], nv0["health"]), (40.0, None))
        self.assertIsNone(nv1["temp"])
        self.assertIsNone(sda["health"])

    def test_not_yet_read_smart_is_no_data(self):
        self.use_udisks(fakehw.FakeUDisks({
            "nvme0n1": fakehw.nvme_drive("SER0", updated=0),
            "sda": fakehw.ata_drive("ATA0", supported=False)}))
        nv0, _nv1, sda, _sdb, _sd = drives.drive_health()
        self.assertIsNone(nv0["health"])
        self.assertIsNone(sda["health"])

    def test_matched_by_serial_when_block_names_differ(self):
        fake = fakehw.FakeUDisks({"nvme9n9": fakehw.nvme_drive("SER0", used=42)})
        self.use_udisks(fake)
        nv0 = drives.drive_health()[0]
        self.assertEqual(nv0["percent_used"], 42)

    def test_garbage_from_busctl(self):
        for junk in ({"data": "x"}, {"data": [None]}, {"data": [{"/p": None}]}, [], "x"):
            drives._udisks_cache = None
            with mock.patch.object(drives, "busctl", return_value=junk):
                self.assertEqual(len(drives.drive_health()), 5)


class BusctlInvocationTests(unittest.TestCase):
    """The real _busctl(): exact flags, and failures turning into None."""

    def test_flags_never_allow_a_prompt_or_autostart(self):
        seen = {}

        def fake_run(cmd, **kw):
            seen["cmd"] = cmd
            return subprocess.CompletedProcess(cmd, 0, '{"type":"s","data":["x"]}', "")
        with mock.patch.object(drives.shutil, "which", return_value="/usr/bin/busctl"), \
             mock.patch.object(drives.subprocess, "run", side_effect=fake_run):
            self.assertEqual(drives._busctl("call", "a", "/b", "c", "d"),
                             {"type": "s", "data": ["x"]})
        self.assertIn("--auto-start=no", seen["cmd"])
        self.assertIn("--allow-interactive-authorization=no", seen["cmd"])
        self.assertIn("--system", seen["cmd"])
        self.assertNotIn("sudo", " ".join(seen["cmd"]))

    def test_denied_missing_and_timeout_are_none(self):
        outcomes = [
            subprocess.CompletedProcess([], 1, "", "Call failed: Access denied"),
            subprocess.CompletedProcess([], 0, "not json", ""),
            subprocess.TimeoutExpired("busctl", 7),
        ]
        for o in outcomes:
            # An exception as side_effect is raised; otherwise return_value.
            run = (mock.patch.object(drives.subprocess, "run", side_effect=o)
                   if isinstance(o, Exception) else
                   mock.patch.object(drives.subprocess, "run", return_value=o))
            with mock.patch.object(drives.shutil, "which", return_value="/usr/bin/busctl"), run:
                self.assertIsNone(drives._busctl("call"))
        with mock.patch.object(drives.shutil, "which", return_value=None):
            self.assertIsNone(drives._busctl("call"))

    def test_fake_busctl_binary_that_denies(self):
        # End to end through a real subprocess: a busctl that refuses like
        # polkit does.
        with tempfile.TemporaryDirectory() as d:
            exe = os.path.join(d, "busctl")
            with open(exe, "w") as f:
                f.write("#!/bin/sh\necho 'Call failed: Interactive authentication "
                        "required.' >&2\nexit 1\n")
            os.chmod(exe, stat.S_IRWXU)
            with mock.patch.dict(os.environ, {"PATH": d + os.pathsep + os.environ["PATH"]}):
                self.assertIsNone(drives._busctl("call", "org.freedesktop.UDisks2", "/",
                                                 "x.y", "Z"))


if __name__ == "__main__":
    unittest.main()
