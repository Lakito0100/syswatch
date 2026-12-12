"""A fake /sys tree and a fake UDisks2 (busctl JSON) for fan and drive-health
tests: point syswatch_sensors.SYS_ROOT at build_tree()'s directory and swap
syswatch_drives.busctl for FakeUDisks(...)."""

import os


def _w(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text if text.endswith("\n") else text + "\n")


def add_hwmon(root, n, name, files):
    d = os.path.join(root, "class", "hwmon", f"hwmon{n}")
    _w(os.path.join(d, "name"), name)
    for k, v in files.items():
        _w(os.path.join(d, k), str(v))
    return d


def add_nvme(root, n, model, serial, temps=None, hwmon_n=None):
    """An NVMe controller nvme<n> with namespace nvme<n>n1 and, if `temps`
    is given, a controller hwmon with those temp* files."""
    ctrl = os.path.join(root, "class", "nvme", f"nvme{n}")
    _w(os.path.join(ctrl, "model"), model + " ")
    _w(os.path.join(ctrl, "firmware_rev"), "FW1")
    _w(os.path.join(ctrl, "serial"), serial + "   ")
    os.makedirs(os.path.join(ctrl, f"nvme{n}n1"), exist_ok=True)
    blk = os.path.join(root, "class", "block", f"nvme{n}n1")
    _w(os.path.join(blk, "size"), str(2000409264))
    os.makedirs(os.path.join(blk, "device"), exist_ok=True)
    if temps is not None:
        hw = os.path.join(ctrl, f"hwmon{hwmon_n if hwmon_n is not None else 50 + n}")
        _w(os.path.join(hw, "name"), "nvme")
        for k, v in temps.items():
            _w(os.path.join(hw, k), str(v))
    return ctrl


def add_block(root, name, model=None, removable=0, rotational=0, partitions=(),
              mmc_name=None):
    blk = os.path.join(root, "class", "block", name)
    _w(os.path.join(blk, "size"), "31116288")
    _w(os.path.join(blk, "removable"), str(removable))
    _w(os.path.join(blk, "queue", "rotational"), str(rotational))
    dev = os.path.join(blk, "device")
    os.makedirs(dev, exist_ok=True)
    if model:
        _w(os.path.join(dev, "model"), model)
        _w(os.path.join(dev, "rev"), "0001")
    if mmc_name:
        _w(os.path.join(dev, "name"), mmc_name)
    for p in partitions:
        _w(os.path.join(root, "class", "block", p, "partition"), "1")
    return blk


def add_drivetemp(root, n, block, temp_milli):
    hw = add_hwmon(root, n, "drivetemp", {"temp1_input": temp_milli,
                                          "temp1_max": 70000, "temp1_crit": 75000})
    os.makedirs(os.path.join(hw, "device", "block", block), exist_ok=True)
    return hw


# ── UDisks2 ──────────────────────────────────────────────────────────────────

def _sv(t, v):
    return {"type": t, "data": v}


def nvme_drive(serial, *, updated=1700000000, warning=(), temp_k=310,
               poh=1234, spare=100, thresh=10, used=3, media=0, written=10**12):
    """A UDisks2 drive with NVMe.Controller; attrs used by SmartGetAttributes."""
    return {
        "ifaces": {
            "org.freedesktop.UDisks2.Drive": {"Serial": _sv("s", serial),
                                              "Model": _sv("s", "FAKE NVME")},
            "org.freedesktop.UDisks2.NVMe.Controller": {
                "SmartUpdated": _sv("t", updated),
                "SmartCriticalWarning": _sv("as", list(warning)),
                "SmartTemperature": _sv("q", temp_k),
                "SmartPowerOnHours": _sv("t", poh),
            },
        },
        "attrs": {"avail_spare": _sv("y", spare), "spare_thresh": _sv("y", thresh),
                  "percent_used": _sv("y", used), "media_errors": _sv("t", media),
                  "total_data_written": _sv("t", written),
                  "wctemp": _sv("q", 357), "cctemp": _sv("q", 358)},
    }


def ata_drive(serial, *, failing=False, attrs_failing=0, secs=3600 * 500,
              temp_k=308.15, updated=1700000000, supported=True):
    return {
        "ifaces": {
            "org.freedesktop.UDisks2.Drive": {"Serial": _sv("s", serial)},
            "org.freedesktop.UDisks2.Drive.Ata": {
                "SmartSupported": _sv("b", supported), "SmartEnabled": _sv("b", supported),
                "SmartUpdated": _sv("t", updated), "SmartFailing": _sv("b", failing),
                "SmartNumAttributesFailing": _sv("i", attrs_failing),
                "SmartPowerOnSeconds": _sv("t", secs),
                "SmartTemperature": _sv("d", temp_k),
            },
        },
    }


def plain_drive(serial):
    return {"ifaces": {"org.freedesktop.UDisks2.Drive": {"Serial": _sv("s", serial)}}}


class FakeUDisks:
    """Callable with busctl()'s signature. `drives` maps a block device name
    (e.g. "nvme0n1") to one of the *_drive() dicts above. deny_objects /
    deny_attrs make the respective call fail the way a denied or missing
    service does (busctl exits non-zero → None)."""

    def __init__(self, drives, deny_objects=False, deny_attrs=False):
        self.drives = drives
        self.deny_objects = deny_objects
        self.deny_attrs = deny_attrs
        self.calls = []

    def __call__(self, *args):
        self.calls.append(args)
        if args[:2] == ("call", "org.freedesktop.UDisks2") and args[3:5] == (
                "org.freedesktop.DBus.ObjectManager", "GetManagedObjects"):
            if self.deny_objects:
                return None
            objs = {}
            for blk, d in self.drives.items():
                dpath = f"/org/freedesktop/UDisks2/drives/D_{blk}"
                objs[dpath] = d["ifaces"]
                objs[f"/org/freedesktop/UDisks2/block_devices/{blk}"] = {
                    "org.freedesktop.UDisks2.Block": {
                        "Device": _sv("ay", list(f"/dev/{blk}".encode()) + [0]),
                        "Drive": _sv("o", dpath)}}
                objs[f"/org/freedesktop/UDisks2/block_devices/{blk}p1"] = {
                    "org.freedesktop.UDisks2.Block": {
                        "Device": _sv("ay", list(f"/dev/{blk}p1".encode()) + [0]),
                        "Drive": _sv("o", dpath)},
                    "org.freedesktop.UDisks2.Partition": {}}
            return {"type": "a{oa{sa{sv}}}", "data": [objs]}
        if len(args) >= 5 and args[4] == "SmartGetAttributes":
            # Every caller must ask for no user interaction.
            assert args[5:] == ("a{sv}", "1", "auth.no_user_interaction", "b", "true"), args
            if self.deny_attrs:
                return None
            blk = args[2].rsplit("/D_", 1)[1]
            return {"type": "a{sv}", "data": [self.drives[blk]["attrs"]]}
        return None
