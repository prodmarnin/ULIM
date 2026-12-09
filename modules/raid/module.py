"""RAID (mdadm): создание массива из выбранных дисков.

ОПАСНО: создание RAID уничтожает данные на дисках.
Поэтому:
  * диски НЕ угадываются из «свободных» автоматически: их задают явно
    --set raid:disks=/dev/sdb,/dev/sdc [--set raid:level=1];
  * без --set план только показывает свободные диски и точную команду;
  * DeploymentEngine спрашивает подтверждение, на дисках делается zero-superblock
    только при создании.

Проверка результата: /proc/mdstat и mdadm --detail.
"""
from __future__ import annotations

from core.system import run
from modules.base import BaseModule, CheckResult, CommandAction, ModulePlan

MD_DEV = "/dev/md/ulim"


def free_disks() -> list[str]:
    """Диски без разделов и точек монтирования (кандидаты для RAID/LVM)."""
    import json

    out = run(["lsblk", "-J", "-o", "NAME,TYPE,SIZE,MOUNTPOINT"], timeout=10)
    try:
        data = json.loads(out.stdout or "{}")
    except json.JSONDecodeError:
        return []
    occupied: set[str] = set()

    def walk(device: dict, root: str) -> None:
        if device.get("mountpoint"):
            occupied.add(root)
        for child in device.get("children") or []:
            walk(child, root)

    result = []
    for disk in data.get("blockdevices", []):
        if disk.get("type") != "disk" or disk.get("mountpoint"):
            continue
        root = disk.get("name", "")
        before = set(occupied)
        for child in disk.get("children") or []:
            walk(child, root)
        if occupied == before:
            result.append(f"/dev/{root}")
    return result


class RaidModule(BaseModule):
    id = "raid"
    title = "RAID (mdadm)"
    description = "Программный RAID-массив"
    packages = {"dnf": ["mdadm"], "apt": ["mdadm"], "default": ["mdadm"]}
    provides = ["storage"]
    ports: list[tuple[int, str]] = []
    topology_keys = []

    def analyze(self, view) -> ModulePlan:  # noqa: ANN001
        plan = ModulePlan(self.id, self.title)
        disks = free_disks()
        plan.settings["free_disks"] = disks
        plan.warnings.append("Создание RAID уничтожает данные на дисках! Только осознанно и с подтверждением")
        if len(disks) < 2:
            plan.warnings.append(f"Свободных дисков меньше двух ({len(disks)}): RAID не создать")
        plan.notes.append("Свободные диски: " + (", ".join(disks) or "нет"))
        plan.notes.append(f"Устройство массива: {MD_DEV}")
        plan.notes.append("Без параметров ничего не выполняется: --set raid:disks=/dev/sdb,/dev/sdc [raid:level=1]")
        plan.commands = self._commands(plan)
        return plan

    def _commands(self, plan: ModulePlan) -> list[CommandAction]:
        raw = plan.settings.get("disks", "")
        disks = [d.strip() for d in str(raw).split(",") if d.strip()]
        if not disks:
            return []
        level = str(plan.settings.get("level", "1"))
        return [CommandAction(
            f"создать RAID{level} из {', '.join(disks)}",
            ["mdadm", "--create", "--run", MD_DEV, "--level", level,
             "--raid-devices", str(len(disks)), *disks],
            rollback_argv=["mdadm", "--stop", MD_DEV],
        )]

    def render(self, plan: ModulePlan) -> list:
        return []  # изменения выполняются командами

    def reconfigure(self, plan: ModulePlan) -> list:
        plan.commands = self._commands(plan)
        return []

    def health(self, plan: ModulePlan | None = None) -> list[CheckResult]:
        mdstat = __import__("pathlib").Path("/proc/mdstat")
        text = mdstat.read_text(encoding="utf-8", errors="replace") if mdstat.exists() else ""
        results = [CheckResult("/proc/mdstat: массив", "md" in text,
                               next((line for line in text.splitlines() if line.startswith("md")), "нет массивов"))]
        if self.tool("mdadm"):
            out = self.run(["mdadm", "--detail", MD_DEV])
            results.append(CheckResult(f"mdadm --detail {MD_DEV}", out.returncode == 0,
                                       (out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr) else ""))
        return results
