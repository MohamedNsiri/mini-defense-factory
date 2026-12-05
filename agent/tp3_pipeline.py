#!/usr/bin/env python3
"""TP3: evidence-grounded, local-only alert -> grouped remediation tickets.

Run from repository root: python3 agent/tp3_pipeline.py [--collect] [--model qwen2.5:7b]
Never consults ground_truth.json; never runs scans outside the existing isolated lab.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
ALERT_DIR = ROOT / "veille" / "instantane"
CMDB_PATH = ROOT / "cmdb" / "cmdb.csv"
SCAN_DIR = ROOT / "results" / "level1"
OUT = ROOT / "results" / "tp3"
TICKETS = ROOT / "tickets" / "tp3"
SCHEMA_PATH = ROOT / "agent" / "tp3_ticket.schema.json"
PROMPT_PATH = ROOT / "agent" / "consignes" / "tp3_prompt.md"


def load_json(path, default=None):
    if not path.exists():
        return default
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def read_csv():
    with CMDB_PATH.open(encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def alerts():
    # Only well-formed alert documents; ignore KEV / EPSS / other JSON.
    found = []
    for path in sorted(ALERT_DIR.glob("*.json")):
        obj = load_json(path)
        if isinstance(obj, dict) and all(k in obj for k in ("id", "cve", "produit", "versions_affectees")):
            found.append((path, obj))
    return found


def evidence(source, detail):
    return {"source": str(source), "detail": detail}


def normalize_version(s):
    m = re.search(r"\d+(?:\.\d+){1,4}", str(s))
    return m.group(0) if m else None


def affected_version(version, specification):
    """Only exact version lists can be safely evaluated, not arbitrary range prose."""
    version = normalize_version(version)
    items = [v.strip() for v in re.split(r"[,;|]", str(specification))]
    parsed = [normalize_version(i) for i in items]
    if not version or not items or any(p is None or re.search(r"[<>*=]|avant|after|before|prior|through|jusqu|à partir", i, re.I) for i, p in zip(items,parsed)):
        return None
    return version in parsed


def parse_nmap(path):
    """Return IP -> port 80 TCP state, scoped to each Nmap host block."""
    states = {}
    if not path.is_file():
        return states, False
    data = path.read_text(encoding="utf-8", errors="replace")
    ip = None
    for line in data.splitlines():
        host = re.match(r"Nmap scan report for (?:.*?\()?((?:\d{1,3}\.){3}\d{1,3})\)?\s*$", line)
        if host:
            ip = host.group(1)
            states.setdefault(ip, None)
        port = re.match(r"80/tcp\s+(open|closed|filtered)\b", line)
        if port and ip:
            states[ip] = port.group(1)
    # Nmap output can be partial; complete marker required for negative inference.
    completed = bool(re.search(r"Nmap done:", data))
    return states, completed


def parse_nuclei(ip, cve):
    path = SCAN_DIR / f"nuclei_{ip}.jsonl"
    if not path.is_file():
        return None, [evidence(path.relative_to(ROOT), "No Nuclei output file; exploitability unknown")]
    matches = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        ident = str(obj.get("template-id", obj.get("templateID", obj.get("info", {}).get("name", ""))))
        host = str(obj.get("host", obj.get("matched-at", "")))
        if cve.lower() in ident.lower() and (ip in host or not host):
            matches.append(line_no)
    if matches:
        return True, [evidence(path.relative_to(ROOT), f"Nuclei matched {cve} at line(s): {matches}")]
    # An empty JSONL is NOT proof that the configuration is not exploitable.
    return None, [evidence(path.relative_to(ROOT), "No matching Nuclei finding; not evidence of non-exploitability")]


def docker_inventory():
    """Inspect ONLY containers in this Compose project; never outside the lab."""
    try:
        cmd = ["docker", "ps", "-q", "--filter", "label=com.docker.compose.project=mini-defense-factory"]
        listed = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=True)
        ids = listed.stdout.split()
        if not ids:
            return {}, "No running Compose containers detected; version confirmation unavailable"
        inspected = subprocess.run(["docker", "inspect", *ids], capture_output=True, text=True, timeout=25, check=True)
        objects = json.loads(inspected.stdout)
    except (OSError, ValueError, subprocess.SubprocessError) as ex:
        return {}, f"Docker inspection unavailable: {ex}"
    inventory = {}
    for obj in objects:
        name = obj.get("Name", "").lstrip("/")
        config = obj.get("Config", {})
        if config.get("Labels", {}).get("com.docker.compose.project") != "mini-defense-factory":
            continue
        networks = obj.get("NetworkSettings", {}).get("Networks", {})
        ips = [v.get("IPAddress") for k,v in networks.items() if k in {"mdf_dmz", "mdf_interne"} and v.get("IPAddress")]
        if not ips:
            continue
        version = None
        service = config.get("Labels", {}).get("com.docker.compose.service", "")
        if service in {"web-front-01", "web-legacy-01", "web-patched-01", "app-01"}:
            try:
                output = subprocess.run(["docker", "exec", name, "httpd", "-v"], capture_output=True, text=True, timeout=10)
                if output.returncode == 0:
                    version = normalize_version(output.stdout)
            except (OSError, subprocess.SubprocessError):
                pass
        inventory[name] = {"name": name, "ips": ips, "version_reelle": version, "image": config.get("Image", ""), "service": service}
    return inventory, None


def reviewed_verdict(cve, machine):
    """Optional human-reviewed non-destructive evidence, never LLM output.

    File is maintained by operators, not automatically trusted from missing scans.
    Every verdict must reference an existing nonempty evidence file inside ROOT.
    """
    path = OUT / "validated_findings.json"
    entries = load_json(path, {"findings": []})
    if not isinstance(entries, dict):
        return None, None
    for item in entries.get("findings", []):
        if not isinstance(item, dict) or item.get("cve") != cve or item.get("machine") != machine:
            continue
        verdict = item.get("exploitable")
        if not isinstance(verdict, bool):
            continue
        rel = item.get("source")
        if not isinstance(rel, str) or not rel.startswith("results/"):
            continue
        resolved = (ROOT / rel).resolve()
        if not resolved.is_relative_to(ROOT.resolve()) or not resolved.is_file() or resolved.stat().st_size == 0:
            continue
        rationale = item.get("justification", "Reviewed by human operator")
        if not isinstance(rationale, str) or not rationale.strip():
            continue
        return verdict, evidence(rel, f"Reviewed verdict={verdict}: {rationale}")
    return None, None


def classification(affected, exposed, exploitable, kev, criticality):
    # None means blocked by missing evidence, not "low risk".
    if affected is False:
        return "aucune_action", None, None
    if affected is None:
        return "a_verifier", None, None
    if exposed is False:
        if exploitable is True:
            return "a_planifier", "moyen", "prochaine fenêtre"
        return "a_verifier", None, None
    if exposed is True:
        if exploitable is True:
            if kev or criticality == 4:
                return "urgent", "critique", "72 h"
            return "urgent", "eleve", "7 j"
        if exploitable is False:
            return "a_documenter", "faible", "cycle normal"
    return "a_verifier", None, None


def safe_slug(text):
    return re.sub(r"[^a-zA-Z0-9._-]+", "-", str(text)).strip("-")[:90] or "unknown"


def call_ollama(payload, model, url):
    """Model writes plan text only; cannot modify the evidence or urgency."""
    prompt = PROMPT_PATH.read_text(encoding="utf-8")
    req = urllib.request.Request(
        url.rstrip("/") + "/api/chat",
        data=json.dumps({"model":model,"stream":False,"format":"json","options":{"temperature":0},"messages":[{"role":"system","content":prompt},{"role":"user","content":json.dumps(payload,ensure_ascii=False)}]}).encode(),
        headers={"Content-Type":"application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req,timeout=180) as resp:
            data=json.load(resp)
        result=json.loads(data["message"]["content"])
        if not isinstance(result,dict):
            raise ValueError("Model JSON must be an object")
        fields={}
        for k in ("resume","plan","contournement"):
            val=result.get(k, "")
            if isinstance(val,str) and val.strip():
                fields[k]=val.strip()[:5000]
        return fields, None
    except (OSError,TimeoutError,ValueError,KeyError,urllib.error.URLError) as exc:
        return {}, str(exc)


def fallback_plan(group):
    return ("1. Confirmer le périmètre et les preuves avec l'équipe responsable. "
            "2. Vérifier dépendances et sauvegardes. "
            "3. Planifier la mise à jour en fenêtre de maintenance, après validation humaine. "
            "4. Tester le service et refaire des contrôles non destructifs. "
            "5. Revenir à la version sauvegardée si les tests échouent.")


def markdown(ticket):
    lines=[f"# TP3 — {ticket['cve']} — {ticket['urgence']}", "",ticket.get("resume", ""),"",
           f"**Délai :** {ticket['delai']}  ",f"**Justification :** {'; '.join(ticket['justification'])}","",
           "## Lots de remédiation"]
    for lot in ticket["lots"]:
        lines += ["",f"### {lot['responsable']} / {lot['zone']} / {lot['fenetre_maintenance']}",
                  f"**Machines :** {', '.join(lot['machines'])}","", "**Plan :**", lot["plan"], ""]
    lines += ["## Preuves", "", "### Exposition"]
    lines += [f"- {p['source']}: {p['detail']}" for p in ticket["preuves"]["exposition"]]
    lines += ["", "### Exploitabilité"]
    lines += [f"- {p['source']}: {p['detail']}" for p in ticket["preuves"]["exploitabilite"]]
    lines += ["", "## Écarts CMDB", ""]
    lines += [f"- {s}" for s in ticket["ecarts_cmdb"]] or ["- Aucun écart confirmé pour ce lot."]
    lines += ["", "## Contournement", ticket["contournement"], "", "**Validation humaine requise avant correction.**", ""]
    return "\n".join(lines)


def pipeline(collect=False, model="qwen2.5:7b", ollama_url="http://127.0.0.1:11434", no_llm=False):
    start=time.monotonic()
    OUT.mkdir(parents=True, exist_ok=True)
    TICKETS.mkdir(parents=True, exist_ok=True)
    if collect:
        subprocess.run(["bash", str(ROOT / "scripts" / "level1_verify.sh")], cwd=ROOT, check=True)
    cmdb=read_csv()
    available, docker_error=docker_inventory()
    discrepancies=[]
    names={m.get("nom","") for m in cmdb}
    if available:
        for name, actual in available.items():
            if name not in names and name != "observateur":
                discrepancies.append({"type":"machine_absente_cmdb","machine":name,"detail":"Running lab container absent from CMDB","preuve":f"docker inspect:{name}"})
    records=[]
    for path, alert in alerts():
        cve=alert["cve"]
        kev=bool(alert.get("kev",False))
        epss=alert.get("epss")
        for m in cmdb:
            if m.get("service","").strip().casefold()!=str(alert["produit"]).strip().casefold():
                continue
            name=m.get("nom","")
            actual=available.get(name)
            if actual and m.get("ip") not in actual["ips"]:
                discrepancies.append({"type":"ip_incorrecte","machine":name,"detail":f"CMDB {m.get('ip')} != runtime {actual['ips']}","preuve":f"docker inspect:{name}"})
            if actual and actual["version_reelle"] and normalize_version(m.get("version_declaree"))!=actual["version_reelle"]:
                discrepancies.append({"type":"version_incorrecte","machine":name,"detail":f"Declared {m.get('version_declaree')} != runtime {actual['version_reelle']}","preuve":f"docker exec {name} httpd -v"})
            if not m.get("contact","").strip():
                discrepancies.append({"type":"contact_manquant","machine":name,"detail":"Empty CMDB contact","preuve":f"cmdb/cmdb.csv:{name}"})
            version=actual["version_reelle"] if actual and actual["version_reelle"] else m.get("version_declaree","")
            affected=affected_version(version,alert["versions_affectees"])
            states,complete=parse_nmap(SCAN_DIR / "nmap_dmz.txt")
            ip=m.get("ip", "")
            if m.get("zone","").strip().lower()=="interne":
                exposed=False   # zone not reachable from observer by architectural design
                exp_ev=[evidence("docker-compose.yml", "Observer connected to DMZ only; internal not exposed to observer")]
            elif complete:
                exposed=states.get(ip)=="open"  # closed/not seen in complete DMZ sweep
                exp_ev=[evidence("results/level1/nmap_dmz.txt", f"Host {ip} port 80 state: {states.get(ip, 'not found in completed scan')}")]
            else:
                exposed=None
                exp_ev=[evidence("results/level1/nmap_dmz.txt", "Missing or incomplete Nmap scan; exposure unknown")]
            exploit, explo_ev=parse_nuclei(ip,cve)
            verified, verified_evidence = reviewed_verdict(cve, name)
            if verified_evidence is not None:
                # Preserve positive scanner findings if a contrary reviewed note exists.
                if exploit is True and verified is False:
                    explo_ev.append(evidence(verified_evidence["source"], "CONFLICT: positive Nuclei finding contradicts reviewed negative; manual recheck required"))
                    exploit = None
                else:
                    exploit = verified
                    explo_ev.append(verified_evidence)
            if affected is False:
                # Version not in affected list, but a positive finding is a conflict.
                if exploit is True:
                    affected = None
                    explo_ev.append(evidence("version cross-check", "CONFLICT: version appears fixed but positive exploit evidence exists; manual recheck required"))
                else:
                    exploit = False
                    explo_ev.append(evidence(f"docker exec {name} httpd -v" if actual and actual["version_reelle"] else f"cmdb/cmdb.csv:{name}",f"Version {version} not in exact affected set: {alert['versions_affectees']}"))
            conclusion,urgence,delai=classification(affected, exposed, exploit, kev, int(m.get("criticite",0) or 0))
            rec={"id":alert["id"],"cve":cve,"machine":name,"ip":ip,"zone":m.get("zone"),"responsable":m.get("contact", ""),"fenetre_maintenance":m.get("fenetre_maintenance", ""),"criticite":m.get("criticite", ""),"kev":kev,"epss":epss,"version_source":"runtime" if actual and actual["version_reelle"] else "cmdb_only","version":version,"affected":affected,"expose":exposed,"exploitable":exploit,"conclusion":conclusion,"urgence":urgence,"delai":delai,"preuves":{"exposition":exp_ev,"exploitabilite":explo_ev,"inventaire":[evidence(f"cmdb/cmdb.csv:{name}", f"Declared service/version {m.get('service')} {m.get('version_declaree')}")],"alerte":[evidence(path.relative_to(ROOT), f"{cve} {alert['versions_affectees']} KEV {kev} EPSS {epss}")]}}
            if actual and actual["version_reelle"]:
                rec["preuves"]["inventaire"].append(evidence(f"docker exec {name} httpd -v",f"Runtime version {actual['version_reelle']}"))
            records.append(rec)
    write_json(OUT / "observations.json", {"observations":records,"docker_warning":docker_error})
    write_json(OUT / "ecarts_cmdb.json", {"detected":discrepancies,"count":len(discrepancies),"note":"Compare against a separately maintained introduced-discrepancy list for Q3.2"})
    blocked=[r for r in records if r["conclusion"]=="a_verifier"]
    write_json(OUT / "a_verifier.json", {"total":len(blocked),"observations":blocked})
    groups={}
    for rec in records:
        if rec["urgence"] is None:
            continue
        # Already patched: document in observations, no remediation ticket.
        if rec["conclusion"]=="aucune_action":
            continue
        key=(rec["cve"],rec["urgence"],rec["responsable"],rec["zone"],rec["fenetre_maintenance"])
        groups.setdefault(key,[]).append(rec)
    ticket_files=[]
    llm_errors=[]
    for (cve,urgence,owner,zone,window), members in sorted(groups.items()):
        evidence_exposure=[p for r in members for p in r["preuves"]["exposition"]]
        evidence_exploit=[p for r in members for p in r["preuves"]["exploitabilite"]]
        matching_ecarts=[d for d in discrepancies if d["machine"] in {r["machine"] for r in members}]
        plan=fallback_plan(members)
        generated={}
        if not no_llm:
            generated,error=call_ollama({"cve":cve,"urgence":urgence,"delai":members[0]["delai"],"machines":[r["machine"] for r in members],"owner":owner,"zone":zone,"fenetre_maintenance":window,"preuves":{"exposition":evidence_exposure,"exploitabilite":evidence_exploit},"ecarts_cmdb":matching_ecarts},model,ollama_url)
            if error:llm_errors.append({"group":str((cve,urgence,owner,zone,window)),"error":error})
        if generated.get("plan"):plan=generated["plan"]
        ticket={"cve":cve,"resume":generated.get("resume",f"Remédiation de {cve} pour {len(members)} machine(s)"),"urgence":urgence,"delai":members[0]["delai"],"justification":[f"Classification computed from confirmed evidence: {urgence}",f"KEV={members[0]['kev']}",f"Machine criticality: {', '.join(str(m['criticite']) for m in members)}"],"preuves":{"exposition":evidence_exposure,"exploitabilite":evidence_exploit},"lots":[{"machines":[r["machine"] for r in members],"responsable":owner,"zone":zone,"fenetre_maintenance":window,"plan":plan}],"contournement":generated.get("contournement","Faire valider une réduction d'exposition temporaire par le responsable, sans changer le lab automatiquement."),"ecarts_cmdb":[d["detail"] for d in matching_ecarts]}
        validate_ticket(ticket)
        name=safe_slug("__".join((cve,urgence,owner or "missing-contact",zone or "unknown",window or "unscheduled")))
        json_path=TICKETS / (name+".json")
        md_path=TICKETS / (name+".md")
        write_json(json_path,ticket)
        md_path.write_text(markdown(ticket),encoding="utf-8")
        ticket_files.extend([str(json_path.relative_to(ROOT)),str(md_path.relative_to(ROOT))])
    duration=round(time.monotonic()-start,3)
    run={"timestamp_utc":dt.datetime.now(dt.timezone.utc).isoformat(),"alerts":len(alerts()),"observations":len(records),"tickets":len(ticket_files)//2,"blocked":len(blocked),"cmdb_discrepancies":len(discrepancies),"elapsed_seconds":duration,"ollama_model":None if no_llm else model,"ollama_errors":llm_errors,"outputs":ticket_files,"collector_invoked":collect}
    write_json(OUT / "run.json",run)
    print(json.dumps(run,ensure_ascii=False,indent=2))
    return run


def validate_ticket(ticket):
    # Strict validation without dependency (also validates against JSON Schema if installed).
    for key in ("cve","urgence","preuves","lots"):
        if key not in ticket:
            raise ValueError(f"Missing required field {key}")
    if ticket["urgence"] not in {"critique","eleve","moyen","faible"}:
        raise ValueError("Invalid urgency")
    if not isinstance(ticket["preuves"],dict) or not {"exposition","exploitabilite"}.issubset(ticket["preuves"]):
        raise ValueError("Invalid evidence")
    for lot in ticket["lots"]:
        if not {"machines","responsable","plan"}.issubset(lot):
            raise ValueError("Missing lot fields")
    try:
        import jsonschema
    except ImportError:
        return
    jsonschema.validate(ticket,load_json(SCHEMA_PATH))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collect",action="store_true",help="Run existing lab-only Nmap/Nuclei verification script")
    parser.add_argument("--model",default=os.environ.get("OLLAMA_MODEL","qwen2.5:7b"))
    parser.add_argument("--ollama-url",default=os.environ.get("OLLAMA_URL","http://127.0.0.1:11434"))
    parser.add_argument("--no-llm",action="store_true",help="Run deterministic analysis and fallback plans only")
    args=parser.parse_args()
    pipeline(collect=args.collect,model=args.model,ollama_url=args.ollama_url,no_llm=args.no_llm)


if __name__=="__main__":
    main()
