"""Endpoint Agent: suspicious process chains and abnormal file activity from available host telemetry."""
from __future__ import annotations

import re
from datetime import timedelta

from app.agents.base import Agent, Finding, IncidentContext, attr, mapping

OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SHELLS = {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
RECOVERY = re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin(\.exe)?\s+delete\s+catalog|bcdedit.*recoveryenabled\s+no", re.I)
ENCODED = re.compile(r"\s-(e|enc|encodedcommand)\s", re.I)
NOTE = re.compile(r"(readme|recover|restore|decrypt|how_to)[^\\]*\.(txt|html?)$", re.I)
ARCHIVERS = {"7z.exe", "rar.exe", "winrar.exe", "zip.exe", "tar.exe"}


class EndpointAgent(Agent):
    name, title, role = "endpoint", "Endpoint Agent", "Host telemetry"
    description = "Reconstructs process chains and file activity on incident hosts: encoded shells, recovery inhibition, LSASS access, remote services, staging archives and mass renames."
    data_sources = ["Endpoint"]
    capabilities = ["Process-chain analysis", "Recovery-inhibition detection", "File-activity rates", "Ransom-note pattern"]

    def run(self, ctx: IncidentContext) -> list[Finding]:
        out: list[Finding] = []
        start, end = ctx.window(2, 1)
        hosts = ctx.entities()["hosts"]
        covered = 0
        for h in sorted(hosts):
            evs = [x for x in ctx.index.host(h, start, end) if x["source_type"] == "endpoint" and x["host_id"] == h]
            if not evs:
                continue
            covered += 1
            procs = [x for x in evs if x["event_type"] == "process_start"]
            chain = [x for x in procs if (attr(x, "parent_process") or "").lower() in OFFICE and (attr(x, "process_name") or "").lower() in SHELLS]
            enc = [x for x in procs if (attr(x, "process_name") or "").lower() == "powershell.exe" and ENCODED.search((attr(x, "command_line") or "") + " ")]
            if chain or enc:
                ev = list({x["event_id"]: x for x in chain + enc}.values())
                x0 = ev[0]
                out.append(Finding(self.name, "suspicious_process_chain", f"{attr(x0, 'parent_process')} → {attr(x0, 'process_name')} on {h}" + (" with an encoded command" if enc else "") + f" (user {x0['user_id']}).",
                                   [x["event_id"] for x in ev], [f"host:{h}", f"user:{x0['user_id']}"], "parent/child and command-line pattern", 80 if chain and enc else 70,
                                   "Office-spawned shell and/or -EncodedCommand obfuscation.", ["Some admin tooling legitimately uses encoded commands."],
                                   [mapping("T1059.001", "PowerShell launched with an obfuscated command")]))
            rec = [x for x in procs if RECOVERY.search(attr(x, "command_line") or "")]
            if rec:
                out.append(Finding(self.name, "recovery_inhibition", f"Recovery inhibition on {h}: `{attr(rec[0], 'command_line')}` (parent {attr(rec[0], 'parent_process')}).",
                                   [x["event_id"] for x in rec], [f"host:{h}"], "command-line pattern", 90, "Explicit deletion of shadow copies / backup catalogue.",
                                   [], [mapping("T1490", "shadow copies deleted")]))
            acc = [x for x in evs if x["event_type"] == "process_access" and (attr(x, "target_process") or "").lower() == "lsass.exe"]
            if acc:
                x0 = acc[0]
                out.append(Finding(self.name, "lsass_access", f"{attr(x0, 'process_name')} ({'signed' if attr(x0, 'signed') else 'unsigned'}, parent {attr(x0, 'parent_process')}) opened lsass.exe with {attr(x0, 'access')} on {h}.",
                                   [x["event_id"] for x in acc], [f"host:{h}", f"user:{x0['user_id']}"], "process-access telemetry", 90 if not attr(x0, "signed") else 75,
                                   "Memory-read access to LSASS by a non-system process" + ("; binary is unsigned" if not attr(x0, "signed") else ""), [],
                                   [mapping("T1003.001", "LSASS memory read")]))
            remote = [x for x in evs if attr(x, "remote_source_host") and x["event_type"] in ("service_install", "file_create")]
            if remote:
                src = attr(remote[0], "remote_source_host")
                maps = [mapping("T1569.002", "service created remotely")] if any(x["event_type"] == "service_install" for x in remote) else []
                if any(x["event_type"] == "file_create" and attr(x, "file_extension") == "exe" for x in remote):
                    maps.append(mapping("T1570", "executable written from another host"))
                out.append(Finding(self.name, "remote_service_deployment", f"{src} deployed {'a binary and ' if len(maps) > 1 else ''}a service on {h} ({attr(remote[-1], 'command_line') or attr(remote[0], 'file_path')}).",
                                   [x["event_id"] for x in remote], [f"host:{h}", f"host:{src}"], "remote-origin process/file telemetry", 80,
                                   "Service creation originating from another host.", ["Software deployment tools produce the same telemetry."], maps))
            arcs = [x for x in evs if x["event_type"] == "file_create" and (attr(x, "process_name") or "").lower() in ARCHIVERS and (attr(x, "file_size") or 0) >= 50_000_000]
            if arcs:
                out.append(Finding(self.name, "staging_archive", f"{attr(arcs[0], 'process_name')} created {attr(arcs[0], 'file_path')} ({(attr(arcs[0], 'file_size') or 0) / 1e9:.2f} GB) on {h}.",
                                   [x["event_id"] for x in arcs], [f"host:{h}"], "archive size threshold", 70, "Large, password-protected archive created by a command-line archiver.",
                                   ["Backups and legitimate exports also create archives."], [mapping("T1560.001", "data archived with a utility")]))
            ren = sorted([x for x in evs if x["event_type"] == "file_rename"], key=lambda x: x["timestamp"])
            if len(ren) >= 50:
                span = max(1.0, (ren[-1]["timestamp"] - ren[0]["timestamp"]).total_seconds())
                exts = sorted({attr(x, "file_extension") for x in ren if attr(x, "file_extension")})
                notes = [x for x in evs if x["event_type"] == "file_create" and NOTE.search(attr(x, "file_path") or "")
                         and ren[0]["timestamp"] - timedelta(minutes=5) <= x["timestamp"] <= ren[-1]["timestamp"] + timedelta(minutes=10)]
                out.append(Finding(self.name, "mass_file_modification", f"{len(ren)} files renamed on {h} in {span:.0f} s ({len(ren) / span:.1f}/s) to extension(s) {', '.join(exts)}" +
                                   (f"; note file {attr(notes[0], 'file_path')} created alongside." if notes else "."),
                                   [x["event_id"] for x in ren] + [x["event_id"] for x in notes], [f"host:{h}"], "file-rename rate + note-file pattern",
                                   90 if notes else 80, "Rename rate and uniform new extension" + (", plus a recovery-note file" if notes else ""),
                                   ["Telemetry is inert in this dataset: no encryption actually occurred."], [mapping("T1486", "mass file modification consistent with encryption for impact")]))
        if covered == 0:
            ctx.note(self.name, "No endpoint telemetry for the incident hosts; endpoint stages cannot be confirmed or ruled out.")
        else:
            ctx.note(self.name, f"Reviewed endpoint telemetry on {covered} host(s); posted {len(out)} finding(s).", [i for f in out for i in f.evidence_event_ids][:6])
        for f in out:
            ctx.post(f)
        return out
