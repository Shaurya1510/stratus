"""The three ready-made hosting policies, and what each one means in words.

`max_members` and `daily_upload_mb` use 0 for "no limit".
"""

PRESETS = {
    "low": {"guest_deploy_enabled": 1, "require_approval": 1, "max_apps_per_device": 1, "max_upload_mb": 5,
            "max_data_mb": 250, "max_memory_mb": 128, "max_cpu_percent": 10, "inactivity_minutes": 30,
            "allowed_runtimes": ["static", "python"],
            "max_members": 10, "storage_per_member_mb": 200, "daily_upload_mb": 50},
    "medium": {"guest_deploy_enabled": 1, "require_approval": 1, "max_apps_per_device": 2, "max_upload_mb": 10,
               "max_data_mb": 500, "max_memory_mb": 256, "max_cpu_percent": 25, "inactivity_minutes": 60,
               "allowed_runtimes": ["static", "python", "node", "java"],
               "max_members": 30, "storage_per_member_mb": 500, "daily_upload_mb": 200},
    "high": {"guest_deploy_enabled": 1, "require_approval": 0, "max_apps_per_device": 4, "max_upload_mb": 10,
             "max_data_mb": 2048, "max_memory_mb": 512, "max_cpu_percent": 50, "inactivity_minutes": 0,
             "allowed_runtimes": ["static", "python", "node", "java"],
             "max_members": 0, "storage_per_member_mb": 2048, "daily_upload_mb": 0},
}

PRESET_TITLES = {
    "low": "Low: safest, for a weak or battery-powered laptop",
    "medium": "Medium: recommended for a class or project team",
    "high": "High: a powerful machine and people you trust",
}

RUNTIME_NAMES = {"static": "websites (HTML/CSS/JS)", "python": "Python", "node": "Node.js", "java": "Java"}


def cores(percent) -> str:
    """A CPU allowance in plain words: 100 % of one core is "1 core", 550 % is "5.5 cores"."""
    value = round((percent or 0) / 100, 2)
    text = f"{value:g}"
    return f"{text} core" if value == 1 else f"{text} cores"


def limit(value, unit: str = "", zero: str = "no limit") -> str:
    return zero if not value else f"{value}{unit}"


def describe_policy(policy: dict) -> list[tuple[str, str]]:
    """(what, how much) rows a host can read at a glance."""
    runtimes = ", ".join(RUNTIME_NAMES.get(item, item) for item in policy.get("allowed_runtimes") or []) or "none"
    return [
        ("RAM per app", gb(policy.get("max_memory_mb", 0))),
        ("CPU per app", cores(policy.get("max_cpu_percent", 0))),
        ("Apps per member", str(policy.get("max_apps_per_device", 0))),
        ("Members", limit(policy.get("max_members"))),
        ("Storage per member", gb(policy.get("storage_per_member_mb", 0))),
        ("Daily upload per member", gb(policy["daily_upload_mb"]) if policy.get("daily_upload_mb") else "no limit"),
        ("Project size", gb(policy.get("max_upload_mb", 0))),
        ("Approval to run a project", "required" if policy.get("require_approval") else "automatic"),
        ("Projects that can run", runtimes if policy.get("guest_deploy_enabled", 1) else "none (hosting off)"),
    ]


# What each row of the hosting limits means, in one line.
EXPLANATIONS = {
    "RAM per app": "the most memory one running project may use; past it the project is stopped",
    "CPU per app": "how many CPU cores one project may keep busy (each CPU thread counts as a core)",
    "Apps per member": "how many projects one member may have on this server at once",
    "Members": "how many people may join this server",
    "Storage per member": "how much Drive space each member gets for their files",
    "Daily upload per member": "how much each member may upload in one day",
    "Project size": "the largest project (compressed) a member may send",
    "Approval to run a project": "whether you check each project before it runs",
    "Projects that can run": "which kinds of project Stratus will build and run",
}

# A project travels in one network message, which is capped at 16 MB (base64
# makes it a third bigger), so no preset may allow more than this.
MAX_PROJECT_MB = 12


def _between(value: float, low: int, high: int, step: int) -> int:
    """`value` kept within [low, high], rounded down to a multiple of `step`."""
    value = max(low, min(high, int(value)))
    return max(low, value - value % step)


def machine_specs(storage=None) -> dict:
    """This laptop's CPU threads, total and free RAM (MB) and free disk (MB) where the server keeps its data."""
    import os, shutil
    from pathlib import Path
    from core.system.linux import memory_status
    memory = memory_status()
    try: disk = shutil.disk_usage(storage or Path.home()).free // 1048576
    except OSError: disk = 0
    return {"cpu": os.cpu_count() or 1, "ram_mb": memory.get("total_mb", 0), "free_mb": memory.get("free_mb", 0),
            "disk_free_mb": disk}


def reserve_mb(total_mb: int) -> int:
    """RAM kept free for the host's own work, by how much the laptop has."""
    if total_mb < 6144: return 512
    if total_mb <= 8192: return 1024
    if total_mb <= 16384: return 1536
    return 2048


def reserve_threads(threads: int) -> int:
    """CPU threads kept for the host: 1 on up to 8 threads, 2 above that."""
    return 1 if threads <= 8 else 2


def available(machine: dict | None) -> dict:
    """What projects may use on this laptop right now.

    RAM: what is free now minus the host's reserve. CPU: every thread but the
    reserved ones, in % of one thread (100 % = one thread).
    """
    machine = machine or {}
    total, free, threads = machine.get("ram_mb", 0), machine.get("free_mb", 0), machine.get("cpu", 0) or 1
    keep, keep_threads = reserve_mb(total), reserve_threads(threads)
    usable_threads = max(1, threads - keep_threads)
    return {"total_mb": total, "free_mb": free, "reserve_mb": keep, "ram_mb": max(0, free - keep),
            "threads": threads, "reserve_threads": keep_threads, "usable_threads": usable_threads,
            "cpu_percent": usable_threads * 100}


def _round(value: float, step: int) -> int:
    return int(round(value / step) * step)


def presets_for(machine: dict | None) -> dict:
    """Low / Medium / High worked out from this laptop, so a bigger laptop offers more.

    RAM per app is a share of the laptop's TOTAL RAM: High 16 %, Medium 8 %,
    Low 3 %, rounded to 128 MB (at least 256 MB), and never more than is
    available for projects right now (free RAM minus the host's reserve).
    CPU per app is a share of the usable threads: High a quarter, Medium an
    eighth, Low one thread (at least 50 %). Storage shares half the free disk.
    Without readings, the fixed PRESETS are used.
    """
    machine = machine or {}
    total, free, threads = machine.get("ram_mb", 0), machine.get("free_mb", 0), machine.get("cpu", 0)
    if not total or not free or not threads:
        return {key: dict(value) for key, value in PRESETS.items()}
    room = available(machine)
    usable = room["usable_threads"]

    def ram(share: float) -> int:
        wanted = max(256, _round(total * share, 128))
        cap = room["ram_mb"] - room["ram_mb"] % 128
        return max(128, min(wanted, cap)) if cap >= 128 else 128

    def cpu(threads_wanted: float) -> int:
        return max(50, min(room["cpu_percent"], _round(threads_wanted * 100, 50)))

    pool = (machine.get("disk_free_mb") or 0) * 0.5 or 100_000
    result = {key: dict(value) for key, value in PRESETS.items()}
    low_cpu = cpu(1)
    medium_cpu = max(low_cpu, cpu(usable * 0.125))          # never less than Low
    high_cpu = max(medium_cpu, cpu(usable * 0.25))
    result["low"].update(max_memory_mb=ram(0.03), max_cpu_percent=low_cpu,
                         max_apps_per_device=1, max_upload_mb=5,
                         storage_per_member_mb=_between(pool / 400, 100, 2048, 50),
                         max_data_mb=_between(pool / 2000, 100, 512, 50))
    result["medium"].update(max_memory_mb=ram(0.08), max_cpu_percent=medium_cpu,
                            max_apps_per_device=_between(usable / 8, 2, 4, 1), max_upload_mb=10,
                            storage_per_member_mb=_between(pool / 120, 250, 10240, 256),
                            max_data_mb=_between(pool / 800, 250, 2048, 256))
    result["high"].update(max_memory_mb=ram(0.16), max_cpu_percent=high_cpu,
                          max_apps_per_device=_between(usable / 4, 3, 8, 1), max_upload_mb=MAX_PROJECT_MB,
                          storage_per_member_mb=_between(pool / 40, 1024, 51200, 1024),
                          max_data_mb=_between(pool / 200, 1024, 8192, 512))
    return result


def gb(mb: float) -> str:
    return f"{mb / 1024:.1f}".rstrip("0").rstrip(".") + " GB" if mb >= 1024 else f"{int(mb)} MB"


def maths_lines(machine: dict | None) -> list[str]:
    """The sums behind the limits, in plain words."""
    room = available(machine)
    return [f"{gb(room['total_mb'])} total, {gb(room['free_mb'])} free now, {gb(room['reserve_mb'])} kept for you "
            f"→ up to {gb(room['ram_mb'])} RAM for projects",
            f"{room['threads']} CPU cores, {room['reserve_threads']} kept for you "
            f"→ up to {cores(room['cpu_percent'])} for projects"]


def recommended_preset(machine: dict | None) -> str:
    machine = machine or {}
    threads, total = machine.get("cpu", 0), machine.get("ram_mb", 0)
    if threads < 4 or (total and total < 4096): return "low"
    return "high" if threads >= 8 and total >= 16384 else "medium"


def project_room_mb() -> int:
    """RAM projects may still use on this laptop now (free minus the host's reserve); 0 when unknown."""
    machine = machine_specs()
    return available(machine)["ram_mb"] if machine.get("ram_mb") else 0
