import json

from vuln_scanner.assets import Asset, AssetType
from vuln_scanner.tools.abstract import AbstractTool
from vuln_scanner.tools.enums import ScanMode, ScanStatus, Severity, TargetType
from vuln_scanner.tools.models import Finding, ScanInput, ScanResult

_SSH_PORTS = {"22", "2222"}


class SSHAuditTool(AbstractTool):
    name: str = "ssh-audit"
    binary: str = "ssh-audit"
    category: str = "network"
    applicable_targets: frozenset[TargetType] = frozenset({TargetType.HOST, TargetType.IP})
    consumes: frozenset[AssetType] = frozenset({AssetType.OPEN_PORT})

    _SSH_PORTS = {"22", "2222", "2022"}

    def asset_predicate(self, asset: Asset) -> bool:
        port = asset.meta.get("port", "")
        service = asset.meta.get("service", "").lower()
        return port in self._SSH_PORTS or "ssh" in service

    def build_command(self, target: str, scan_input: ScanInput) -> list[str]:
        host = target.replace("http://", "").replace("https://", "")
        cmd = [self.binary, "-j"]

        if scan_input.mode == ScanMode.PARANOID:
            cmd += ["-T", "5"]  # shorter connect timeout, less footprint

        cmd += scan_input.extra_args
        cmd.append(host)
        return cmd

    def parse_output(self, raw: str, target: str) -> list[Finding]:
        if not raw.strip():
            return []
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []

        findings: list[Finding] = []
        host = data.get("target", target)

        _sev_map = {"critical": Severity.CRITICAL, "warning": Severity.MEDIUM}

        recs = data.get("recommendations") or {}
        for level, categories in recs.items():
            severity = _sev_map.get(level, Severity.LOW)
            for action, algo_groups in categories.items():
                for algo_type, algos in algo_groups.items():
                    for algo in algos:
                        name = algo if isinstance(algo, str) else algo.get("name", str(algo))
                        findings.append(
                            Finding(
                                title=f"SSH: {action} {algo_type} — {name}",
                                severity=severity,
                                description=(
                                    f"Recommendation: {action} {algo_type} algorithm '{name}'. Severity: {level}."
                                ),
                                tool=self.name,
                                target=host,
                                raw={"level": level, "action": action, "algo_type": algo_type, "name": name},
                            )
                        )

        # Banner info
        banner = data.get("banner") or {}
        if banner:
            raw_banner = banner.get("raw", "")
            findings.append(
                Finding(
                    title=f"SSH Banner: {raw_banner[:80]}",
                    severity=Severity.INFO,
                    description=f"SSH server banner: {raw_banner}",
                    tool=self.name,
                    target=host,
                    raw=banner,
                )
            )

        return findings

    def run(self, target: str, scan_input: ScanInput) -> ScanResult:
        from vuln_scanner.tools.abstract import _parse_open_port

        host, port = _parse_open_port(target)
        if port and port not in _SSH_PORTS:
            return ScanResult(tool=self.name, target=target, duration=0.0, status=ScanStatus.SKIPPED)
        return super().run(f"{host}:{port}" if port else target, scan_input)
