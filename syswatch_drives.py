#!/usr/bin/env python3
"""syswatch_drives — per-drive SSD health, without root.

Two sources, both unprivileged and read-only:

1. sysfs, always: NVMe controllers under /sys/class/nvme (model, firmware,
   temperature with its max/crit thresholds and alarm from the controller's
   hwmon), SATA drives' temperature from the `drivetemp` hwmon if that
   module happens to be loaded (syswatch never loads it).
2. UDisks2 over D-Bus, if the daemon is running: the NVMe.Controller
   properties plus SmartGetAttributes (percentage used, spare, media errors,
   data written) for NVMe; the Drive.Ata SMART properties for SATA.

UDisks2 is reached with `busctl` (part of systemd), never auto-started, with
interactive authorization off and `auth.no_user_interaction` set, so it can
never pop up a polkit password prompt. Anything denied, missing or
unparseable silently leaves the sysfs values. syswatch never runs smartctl or
nvme-cli for this, and never opens /dev/nvme* or /dev/sd* itself.

UDisks2 answers are cached for UDISKS_TTL seconds; sysfs (temperatures) is
re-read on every call, which is cheap.
"""

import glob
import json
import os
import re
import shutil
import subprocess
import threading
import time

import syswatch_sensors as sensors

UDISKS_TTL = 300.0        # seconds between UDisks2 refreshes
_BUSCTL_TIMEOUT = 5       # seconds, per busctl call
_UDISKS = "org.freedesktop.UDisks2"
_IFACE_DRIVE = "org.freedesktop.UDisks2.Drive"
_IFACE_NVME  = "org.freedesktop.UDisks2.NVMe.Controller"
_IFACE_ATA   = "org.freedesktop.UDisks2.Drive.Ata"
_IFACE_BLOCK = "org.freedesktop.UDisks2.Block"
_IFACE_PART  = "org.freedesktop.UDisks2.Partition"

# Block devices that are never physical drives.
_SKIP_BLOCK = re.compile(r"^(loop|ram|zram|dm-|md|sr|fd|nbd|mtdblock)")


def _sys(*parts):
    return os.path.join(sensors.SYS_ROOT, *parts)


# ── busctl (replaceable in tests) ────────────────────────────────────────────

def _busctl(*args):
    """Run busctl against the system bus and return its parsed --json output,
    or None on any failure (busctl missing, UDisks2 not running, access
    denied, systemd too old for --json, timeout). Never raises."""
    if not shutil.which("busctl"):
        return None
    cmd = ["busctl", "--system", "--json=short", "--no-pager",
           "--auto-start=no", "--allow-interactive-authorization=no",
           f"--timeout={_BUSCTL_TIMEOUT}", *args]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=_BUSCTL_TIMEOUT + 2,
                           env=dict(os.environ, SYSTEMD_PAGER="", LC_ALL="C"))
    except Exception:
        return None
    if r.returncode != 0 or not r.stdout.strip():
        return None
    try:
        return json.loads(r.stdout)
    except ValueError:
        return None


busctl = _busctl  # tests swap this for a fake


def _v(props, key):
    """Value of a D-Bus property from busctl JSON ({"type", "data"})."""
    p = props.get(key) if isinstance(props, dict) else None
    return p.get("data") if isinstance(p, dict) else None


def _kelvin_to_c(k):
    try:
        k = float(k)
    except (TypeError, ValueError):
        return None
    return round(k - 273.15, 1) if k > 0 else None


# ── sysfs ────────────────────────────────────────────────────────────────────

def _milli_c(path):
    """A hwmon millidegree attribute as °C, or None if absent or absurd
    (unset NVMe sensors report thresholds like 65261.85 °C)."""
    v = sensors.read_sysfs_int(path)
    if v is None:
        return None
    c = v / 1000.0
    return round(c, 1) if -40 < c < 200 else None


def _hwmon_temp(hwmon_dirs):
    """(temp, max, crit, alarm) in °C from the first hwmon that has a
    temperature, preferring the input labelled "Composite" (NVMe). Values the
    driver doesn't expose are None; absurd thresholds (unset sensors report
    e.g. 65261.85 °C) are dropped."""
    for hw in hwmon_dirs:
        inputs = sorted(glob.glob(os.path.join(hw, "temp*_input")), key=sensors._natural_key)
        if not inputs:
            continue
        chosen = inputs[0]
        for inp in inputs:
            lbl = sensors.read_sysfs(inp.replace("_input", "_label")) or ""
            if lbl.strip().lower() == "composite":
                chosen = inp
                break
        base = chosen[:-len("_input")]
        temp = _milli_c(base + "_input")
        if temp is None:
            continue
        alarms = [sensors.read_sysfs_int(base + s)
                  for s in ("_alarm", "_max_alarm", "_crit_alarm")]
        alarm = any(a for a in alarms if a is not None) if any(
            a is not None for a in alarms) else None
        return temp, _milli_c(base + "_max"), _milli_c(base + "_crit"), alarm
    return None, None, None, None


def _block_size_bytes(name):
    sectors = sensors.read_sysfs_int(_sys("class/block", name, "size"))
    return sectors * 512 if sectors else None


def _sysfs_drives():
    """Physical drives as seen in sysfs, keyed by kernel name: NVMe
    controllers (nvme0, with their namespace block device), SATA/SCSI disks
    (sda) and MMC/SD (mmcblk0)."""
    drives = {}
    for ctrl in sorted(glob.glob(_sys("class/nvme/nvme*")), key=sensors._natural_key):
        name = os.path.basename(ctrl)
        if not re.match(r"^nvme\d+$", name):
            continue
        ns = [os.path.basename(p) for p in glob.glob(os.path.join(ctrl, "nvme*n*"))]
        ns = sorted((n for n in ns if re.match(r"^nvme\d+(c\d+)?n\d+$", n)),
                    key=sensors._natural_key)
        # With native multipath the controller holds nvme0c0n1 while the block
        # device is nvme0n1: report the block name users know.
        block = re.sub(r"c\d+n", "n", ns[0]) if ns else None
        hwmons = (glob.glob(os.path.join(ctrl, "hwmon*"))
                  + glob.glob(os.path.join(ctrl, "device", "hwmon", "hwmon*")))
        temp, tmax, tcrit, alarm = _hwmon_temp(sorted(hwmons, key=sensors._natural_key))
        drives[name] = {
            "name":      name,
            "block":     block,
            "kind":      "nvme",
            "model":     sensors.read_sysfs(os.path.join(ctrl, "model")) or None,
            "firmware":  sensors.read_sysfs(os.path.join(ctrl, "firmware_rev")) or None,
            "serial":    sensors.read_sysfs(os.path.join(ctrl, "serial")) or None,
            "size":      _block_size_bytes(block) if block else None,
            "temp":      temp, "temp_max": tmax, "temp_crit": tcrit,
            "temp_alarm": alarm,
        }

    # drivetemp hwmons, mapped to their SCSI device's block name.
    drivetemp = {}
    for hw in glob.glob(_sys("class/hwmon/hwmon*")):
        if sensors.read_sysfs(os.path.join(hw, "name")) != "drivetemp":
            continue
        for blk in glob.glob(os.path.join(hw, "device", "block", "*")):
            drivetemp[os.path.basename(blk)] = hw

    for blk in sorted(glob.glob(_sys("class/block/*")), key=sensors._natural_key):
        name = os.path.basename(blk)
        if _SKIP_BLOCK.match(name) or name.startswith("nvme"):
            continue
        if os.path.exists(os.path.join(blk, "partition")):
            continue
        if not os.path.exists(os.path.join(blk, "device")):
            continue  # virtual
        if name.startswith("mmcblk"):
            if re.search(r"(boot\d|rpmb)$", name):
                continue  # eMMC hardware partitions
            kind = "mmc"
        elif re.match(r"^(sd|hd)[a-z]+$", name):
            kind = "sata"
        else:
            continue
        dev = os.path.join(blk, "device")
        temp, tmax, tcrit, alarm = _hwmon_temp(
            [drivetemp[name]] if name in drivetemp else [])
        model = (sensors.read_sysfs(os.path.join(dev, "model"))
                 or sensors.read_sysfs(os.path.join(dev, "name")) or None)
        fw = (sensors.read_sysfs(os.path.join(dev, "rev"))
              or sensors.read_sysfs(os.path.join(dev, "fwrev")) or None)
        if fw and not fw.strip("0x"):
            fw = None  # SD cards commonly report 0x0: no information
        drives[name] = {
            "name":      name,
            "block":     name,
            "kind":      kind,
            "model":     model,
            "firmware":  fw,
            "serial":    sensors.read_sysfs(os.path.join(dev, "serial")) or None,
            "size":      _block_size_bytes(name),
            "rotational": sensors.read_sysfs_int(os.path.join(blk, "queue", "rotational")),
            "removable": sensors.read_sysfs_int(os.path.join(blk, "removable")),
            "temp":      temp, "temp_max": tmax, "temp_crit": tcrit,
            "temp_alarm": alarm,
        }
    return drives


# ── UDisks2 ──────────────────────────────────────────────────────────────────

def _udisks_objects():
    """{drive object path: {"blocks": [kernel names], iface: props}} from
    one GetManagedObjects call, or None when UDisks2 isn't reachable."""
    out = busctl("call", _UDISKS, "/org/freedesktop/UDisks2",
                 "org.freedesktop.DBus.ObjectManager", "GetManagedObjects")
    try:
        objs = out["data"][0]
    except (TypeError, KeyError, IndexError):
        return None
    if not isinstance(objs, dict):
        return None
    drives = {}
    for path, ifaces in objs.items():
        if isinstance(ifaces, dict) and _IFACE_DRIVE in ifaces:
            entry = drives.setdefault(path, {"blocks": []})
            entry.update({k: v for k, v in ifaces.items()
                          if k in (_IFACE_DRIVE, _IFACE_NVME, _IFACE_ATA)})
    for ifaces in objs.values():
        if not isinstance(ifaces, dict):
            continue
        blk = ifaces.get(_IFACE_BLOCK)
        if not blk or _IFACE_PART in ifaces:
            continue
        drive_path = _v(blk, "Drive")
        dev = _v(blk, "Device")
        if drive_path in drives and isinstance(dev, list):
            try:
                name = bytes(dev).rstrip(b"\0").decode()
            except (ValueError, TypeError):
                continue
            drives[drive_path]["blocks"].append(os.path.basename(name))
    return drives


def _nvme_from_udisks(path, entry):
    """Health fields for one NVMe drive, or {} when UDisks2 has no SMART data
    for it (yet)."""
    ctrl = entry.get(_IFACE_NVME) or {}
    updated = _v(ctrl, "SmartUpdated")
    if not updated:
        return {}  # UDisks2 hasn't read the health log; values would be zeros
    h = {
        "source":           "udisks2",
        "smart_updated":    updated,
        "critical_warning": [w for w in (_v(ctrl, "SmartCriticalWarning") or [])
                             if isinstance(w, str)],
        "power_on_hours":   _v(ctrl, "SmartPowerOnHours"),
        "udisks_temp":      _kelvin_to_c(_v(ctrl, "SmartTemperature")),
    }
    attrs = busctl("call", _UDISKS, path, _IFACE_NVME, "SmartGetAttributes",
                   "a{sv}", "1", "auth.no_user_interaction", "b", "true")
    try:
        a = attrs["data"][0]
    except (TypeError, KeyError, IndexError):
        a = None
    if isinstance(a, dict):
        h["percent_used"]  = _v(a, "percent_used")
        h["avail_spare"]   = _v(a, "avail_spare")
        h["spare_thresh"]  = _v(a, "spare_thresh")
        h["media_errors"]  = _v(a, "media_errors")
        h["data_written"]  = _v(a, "total_data_written")
        h["udisks_temp_max"]  = _kelvin_to_c(_v(a, "wctemp"))
        h["udisks_temp_crit"] = _kelvin_to_c(_v(a, "cctemp"))
    return h


def _ata_from_udisks(entry):
    ata = entry.get(_IFACE_ATA) or {}
    if not _v(ata, "SmartSupported") or not _v(ata, "SmartEnabled"):
        return {}
    updated = _v(ata, "SmartUpdated")
    if not updated:
        return {}
    secs = _v(ata, "SmartPowerOnSeconds")
    return {
        "source":           "udisks2",
        "smart_updated":    updated,
        "smart_failing":    bool(_v(ata, "SmartFailing")),
        "attrs_failing":    _v(ata, "SmartNumAttributesFailing"),
        "power_on_hours":   int(secs // 3600) if isinstance(secs, (int, float)) and secs > 0 else None,
        "udisks_temp":      _kelvin_to_c(_v(ata, "SmartTemperature")),
    }


def _match_udisks(drive, udisks):
    """The UDisks2 drive object for a sysfs drive: by block device name,
    else by serial number."""
    for path, entry in udisks.items():
        if drive.get("block") and drive["block"] in entry["blocks"]:
            return path, entry
    serial = (drive.get("serial") or "").strip()
    if serial:
        for path, entry in udisks.items():
            if (_v(entry.get(_IFACE_DRIVE), "Serial") or "").strip() == serial:
                return path, entry
    return None, None


# ── health summary ───────────────────────────────────────────────────────────

def _summarize(d):
    """Set d["health"] ("OK" / "WARNING" / None = no health data) and
    d["reasons"] (why it's WARNING)."""
    reasons = []
    if d.get("critical_warning"):
        reasons.append("critical warning: " + ", ".join(d["critical_warning"]))
    spare, thresh = d.get("avail_spare"), d.get("spare_thresh")
    if spare is not None and thresh is not None and spare < thresh:
        reasons.append("spare below threshold")
    if d.get("smart_failing"):
        reasons.append("SMART failing")
    if d.get("attrs_failing"):
        reasons.append(f"{d['attrs_failing']} SMART attribute(s) failing")
    if d.get("temp_alarm"):
        reasons.append("temperature alarm")
    if reasons:
        d["health"] = "WARNING"
    elif d.get("source") == "udisks2":
        d["health"] = "OK"
    else:
        d["health"] = None
    d["reasons"] = reasons
    return d


# ── public API ───────────────────────────────────────────────────────────────

_lock         = threading.Lock()
_udisks_cache = None   # (monotonic ts, {drive path: health dict})


def _udisks_health(sys_drives, force=False):
    """{sysfs drive name: UDisks2 health fields}, cached for UDISKS_TTL."""
    global _udisks_cache
    now = time.monotonic()
    with _lock:
        if (not force and _udisks_cache is not None
                and now - _udisks_cache[0] < UDISKS_TTL):
            return _udisks_cache[1]
    result = {}
    udisks = _udisks_objects()
    if udisks:
        for name, d in sys_drives.items():
            path, entry = _match_udisks(d, udisks)
            if entry is None:
                continue
            if d["kind"] == "nvme" and _IFACE_NVME in entry:
                result[name] = _nvme_from_udisks(path, entry)
            elif _IFACE_ATA in entry:
                result[name] = _ata_from_udisks(entry)
    with _lock:
        _udisks_cache = (now, result)
    return result


def drive_health(force=False):
    """A list of per-drive dicts (sorted NVMe, SATA, MMC), each with only the
    values that could actually be read:

      name, block, kind ("nvme" | "sata" | "mmc"), model, firmware, size,
      temp / temp_max / temp_crit (°C), temp_alarm,
      health ("OK" | "WARNING" | None for no health data), reasons,
      and from UDisks2: critical_warning, percent_used, avail_spare,
      spare_thresh, media_errors, data_written (bytes), power_on_hours,
      smart_failing, attrs_failing, smart_updated (epoch s).

    Never raises; an empty list means no drive was found.
    """
    try:
        sys_drives = _sysfs_drives()
    except Exception as e:
        sensors.note_error("drives._sysfs_drives", e)
        sys_drives = {}
    try:
        extra = _udisks_health(sys_drives, force=force) if sys_drives else {}
    except Exception as e:
        sensors.note_error("drives._udisks_health", e)
        extra = {}
    out = []
    for name, d in sys_drives.items():
        d = dict(d)
        u = extra.get(name) or {}
        for k, v in u.items():
            if v is not None:
                d[k] = v
        # Prefer the live sysfs temperature; UDisks2's is up to TTL old.
        if d.get("temp") is None and d.get("udisks_temp") is not None:
            d["temp"] = d["udisks_temp"]
        if d.get("temp_max") is None and d.get("udisks_temp_max") is not None:
            d["temp_max"] = d["udisks_temp_max"]
        if d.get("temp_crit") is None and d.get("udisks_temp_crit") is not None:
            d["temp_crit"] = d["udisks_temp_crit"]
        for k in ("udisks_temp", "udisks_temp_max", "udisks_temp_crit", "serial"):
            d.pop(k, None)
        out.append(_summarize(d))
    order = {"nvme": 0, "sata": 1, "mmc": 2}
    out.sort(key=lambda d: (order.get(d["kind"], 9), sensors._natural_key(d["name"])))
    return out


def health_summary(drives):
    """(highest percent_used, warning 0/1) across drives, for the logger CSV;
    each None when no drive has the data."""
    used = [d["percent_used"] for d in drives if d.get("percent_used") is not None]
    with_health = [d for d in drives if d.get("health") is not None]
    warn = (1 if any(d["health"] == "WARNING" for d in with_health) else 0) if with_health else None
    return (max(used) if used else None, warn)


def detail_fields(d, fmt_bytes):
    """The per-drive values worth showing, as (label, text, level) triples
    with level "ok" | "warn" | "crit" | None. Missing values are left out."""
    f = []
    pu = d.get("percent_used")
    if pu is not None:
        f.append(("used", f"{pu}%", "crit" if pu >= 100 else "warn" if pu >= 80 else "ok"))
    sp, th = d.get("avail_spare"), d.get("spare_thresh")
    if sp is not None:
        txt = f"{sp}%" + (f" (min {th}%)" if th is not None else "")
        f.append(("spare", txt, "crit" if th is not None and sp < th else "ok"))
    t = d.get("temp")
    if t is not None:
        lim = d.get("temp_max")
        txt = f"{t:.0f}°C" + (f" (max {lim:.0f})" if lim is not None else "")
        crit = d.get("temp_crit")
        level = ("crit" if d.get("temp_alarm") or (crit is not None and t >= crit)
                 else "warn" if lim is not None and t >= lim else None)
        f.append(("temp", txt, level))
    poh = d.get("power_on_hours")
    if poh is not None:
        f.append(("on", f"{poh} h", None))
    dw = d.get("data_written")
    if dw:
        f.append(("written", fmt_bytes(dw), None))
    me = d.get("media_errors")
    if me:
        f.append(("media errors", str(me), "crit"))
    return f


def drive_title(d):
    """'nvme0n1  SAMSUNG MZVLB1T0HBLR-000L7 (fw 5M2QEXF7)'"""
    t = d.get("block") or d["name"]
    if d.get("model"):
        t += f"  {d['model']}"
    if d.get("firmware"):
        t += f" (fw {d['firmware']})"
    return t
