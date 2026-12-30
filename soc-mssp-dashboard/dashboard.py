"""Build a transparent, offline SOC and MSSP governance dashboard."""
from __future__ import annotations
import argparse
import html
import json
import math
import statistics
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parent
SEVERITIES = ("P1", "P2", "P3")
STAGES = ("new", "acknowledged", "contained", "closed")
COVERAGE = ("validated", "telemetry_only", "planned")
TIME_FIELDS = ("signal_at", "detected_at", "opened_at", "ack_at", "contain_at", "closed_at")
INCIDENT_FIELDS = {"case_id","provider","severity","use_case","status",*TIME_FIELDS}
ROOT_FIELDS = {"schema_version","window_start","as_of","providers","targets","objectives","coverage","incidents"}


class DataError(ValueError):
    """Bad dashboard input: refuse to calculate misleading metrics."""


def exact(value, keys, context):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise DataError(f"{context}: missing or unexpected fields")


def json_pairs(pairs):
    out = {}
    for k,v in pairs:
        if k in out: raise DataError("Duplicate JSON property")
        out[k]=v
    return out


def parse_time(value, label, optional=False):
    if value is None and optional: return None
    if not isinstance(value,str) or not value.endswith("Z"):
        raise DataError(f"{label}: UTC timestamp required (YYYY-MM-DDTHH:MM:SSZ)")
    try:
        t=datetime.strptime(value,"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc: raise DataError(f"{label}: malformed timestamp") from exc
    # strptime accepts some unpadded fields; enforce a canonical representation.
    if t.strftime("%Y-%m-%dT%H:%M:%SZ") != value: raise DataError(f"{label}: noncanonical timestamp")
    return t


def minutes(start, end):
    return (end-start).total_seconds()/60


def validate(raw):
    exact(raw,ROOT_FIELDS,"dataset")
    if type(raw["schema_version"]) is not int or raw["schema_version"]!=1:
        raise DataError("dataset: unsupported schema version")
    start=parse_time(raw["window_start"],"window_start")
    as_of=parse_time(raw["as_of"],"as_of")
    if start>=as_of: raise DataError("window_start must precede as_of")
    providers={}
    if not isinstance(raw["providers"],list) or not raw["providers"]: raise DataError("providers must be a nonempty list")
    for p in raw["providers"]:
        exact(p,{"id","name"},"provider")
        if any(not isinstance(p[k],str) or not p[k].strip() or len(p[k])>80 for k in ("id","name")) or p["id"] in providers:
            raise DataError("invalid or duplicate provider")
        providers[p["id"]]=p["name"]
    exact(raw["targets"],SEVERITIES,"targets")
    for sev in SEVERITIES:
        target=raw["targets"][sev]; exact(target,{"ack_min","contain_min"},f"target {sev}")
        if any(type(v) is not int or v<=0 for v in target.values()) or target["contain_min"]<target["ack_min"]:
            raise DataError(f"invalid target {sev}")
    objectives=raw["objectives"]
    if (not isinstance(objectives,list) or not objectives or any(not isinstance(x,str) or not x.strip() or len(x)>100 for x in objectives)
            or len(objectives)!=len(set(objectives))): raise DataError("invalid or duplicate objective")
    coverage={}
    if not isinstance(raw["coverage"],list): raise DataError("coverage must be a list")
    for row in raw["coverage"]:
        exact(row,{"provider","objective","status"},"coverage")
        if (not isinstance(row["provider"],str) or not isinstance(row["objective"],str)
                or row["provider"] not in providers or row["objective"] not in objectives or row["status"] not in COVERAGE):
            raise DataError("invalid coverage record")
        key=(row["provider"],row["objective"])
        if key in coverage: raise DataError("duplicate provider/objective pair")
        coverage[key]=row["status"]
    expected={(p,o) for p in providers for o in objectives}
    if set(coverage)!=expected: raise DataError("coverage must contain every expected provider/objective pair")
    if not isinstance(raw["incidents"],list): raise DataError("incidents must be a list")
    incidents=[]; seen=set()
    for row in raw["incidents"]:
        exact(row,INCIDENT_FIELDS,"incident")
        if (not isinstance(row["case_id"],str) or not row["case_id"] or len(row["case_id"])>80
            or row["case_id"] in seen): raise DataError("invalid or duplicate case_id")
        seen.add(row["case_id"])
        for k, valid in (("provider",providers),("severity",SEVERITIES),("status",STAGES),("use_case",objectives)):
            if not isinstance(row[k],str) or row[k] not in valid: raise DataError(f"invalid {k} for {row['case_id']}")
        rec={**row, **{k:parse_time(row[k],f"{row['case_id']} {k}",k!="opened_at") for k in TIME_FIELDS}}
        if not start<=rec["opened_at"]<=as_of: raise DataError("incident intake outside reporting window")
        ts=[rec[k] for k in TIME_FIELDS if rec[k] is not None]
        if ts!=sorted(ts) or any(x>as_of for x in ts): raise DataError("incident chronology invalid or in future")
        stage=STAGES.index(rec["status"])
        for index, field in enumerate(("ack_at","contain_at","closed_at"),1):
            if rec[field] is not None and stage<index:
                raise DataError(f"{row['case_id']}: completed milestone conflicts with status")
        incidents.append(rec)
    return {"start":start,"as_of":as_of,"providers":providers,"targets":raw["targets"],
            "objectives":objectives,"coverage":coverage,"incidents":incidents}


def evaluate_milestone(case, field, threshold, cutoff):
    """Completed boundary is on-time; an incomplete case is overdue only after the deadline."""
    completed=case[field]
    age=minutes(case["opened_at"],cutoff)
    stage_index={"ack_at":1,"contain_at":2}[field]
    if completed is not None:
        elapsed=minutes(case["opened_at"],completed)
        return ("met" if elapsed<=threshold else "breached", elapsed)
    if STAGES.index(case["status"])>=stage_index:
        return ("unknown",None) # Milestone implied complete but evidence absent.
    return ("breached" if age>threshold else "pending",None)


def nearest_rank(values, q):
    """Nearest-rank percentile (1-based ceil(q*n)), or None with zero observations."""
    if not values:return None
    return sorted(values)[max(0,math.ceil(q*len(values))-1)]


def sla_summary(outcomes):
    counts=Counter(status for status,_ in outcomes)
    complete=[duration for _,duration in outcomes if duration is not None]
    eligible=counts["met"]+counts["breached"]
    return {"met":counts["met"],"breached":counts["breached"],"pending":counts["pending"],
            "unknown":counts["unknown"],"eligible":eligible,"rate":counts["met"]/eligible if eligible else None,
            "sample":len(complete),"p50":statistics.median(complete) if complete else None,
            "p90":nearest_rank(complete,.9)}


def metric_group(cases, targets, cutoff):
    ack=[]; contain=[]; detection=[]; exceptions=[]; backlog=[]
    for case in cases:
        severity=case["severity"]; limits=targets[severity]
        a=evaluate_milestone(case,"ack_at",limits["ack_min"],cutoff)
        c=evaluate_milestone(case,"contain_at",limits["contain_min"],cutoff)
        ack.append(a);contain.append(c)
        age=minutes(case["opened_at"],cutoff)
        conditions=[]
        if a[0] in ("breached","unknown"):conditions.append("Ack "+a[0])
        if c[0] in ("breached","unknown"):conditions.append("Containment "+c[0])
        if case["signal_at"] is not None and case["detected_at"] is not None:
            detection.append(minutes(case["signal_at"],case["detected_at"]))
        else: conditions.append("Detection timestamps missing")
        if case["status"]=="closed" and case["closed_at"] is None:conditions.append("Closure timestamp missing")
        if conditions: exceptions.append({"id":case["case_id"],"provider":case["provider"],
            "severity":severity,"age":age,"status":case["status"],"issues":conditions})
        if case["status"]!="closed":
            backlog.append({"id":case["case_id"],"provider":case["provider"],"severity":severity,
                            "age":age,"status":case["status"],"ack":a[0],"contain":c[0]})
    sort_key=lambda row:(SEVERITIES.index(row["severity"]),-row["age"],row["id"])
    exceptions.sort(key=sort_key); backlog.sort(key=sort_key)
    return {"count":len(cases),"ack":sla_summary(ack),"contain":sla_summary(contain),
        "detection":{"sample":len(detection),"unknown":len(cases)-len(detection),
         "p50":statistics.median(detection) if detection else None,"p90":nearest_rank(detection,.9)},
        "backlog":backlog,"exceptions":exceptions}


def report(raw):
    d=validate(raw)
    overall=metric_group(d["incidents"],d["targets"],d["as_of"])
    providers=[]
    for pid in sorted(d["providers"]):
        m=metric_group([c for c in d["incidents"] if c["provider"]==pid],d["targets"],d["as_of"])
        cov=Counter(d["coverage"][(pid,o)] for o in d["objectives"])
        providers.append({"id":pid,"name":d["providers"][pid],**m,"coverage":dict(cov),
                          "coverage_rate":cov["validated"]/len(d["objectives"])})
    # Strict deterministic tie behavior: provider ID breaks display-order ties; recommendations list all equals.
    comparable=[x for x in providers if x["contain"]["rate"] is not None]
    weakest=[]
    if comparable:
        low=min(x["contain"]["rate"] for x in comparable)
        weakest=[x["name"] for x in comparable if x["contain"]["rate"]==low]
    total_pairs=len(d["coverage"]); validated=sum(x=="validated" for x in d["coverage"].values())
    return {**d,"overall":overall,"provider_metrics":providers,
            "validated":validated,"coverage_pairs":total_pairs,"coverage_rate":validated/total_pairs,
            "weakest_containment":weakest}


def pct(num):return "—" if num is None else f"{num*100:.1f}%"
def mintext(num):return "—" if num is None else f"{num:.0f} min"
def age_text(num):
    return f"{num/60:.1f} h" if num>=60 else f"{num:.0f} min"
def esc(value):return html.escape(str(value),quote=True)


def metric_card(label,value,details,tone=""):
    return f'<article class="metric {tone}"><p>{esc(label)}</p><strong>{esc(value)}</strong><small>{esc(details)}</small></article>'
def sla_bits(sla):
    return f"{sla['met']}/{sla['eligible']} eligible · {sla['pending']} pending · {sla['unknown']} unknown"
def bar(rate):
    width=0 if rate is None else rate*100
    return f'<div class="track" aria-hidden="true"><span style="width:{width:.2f}%"></span></div>'
def badge(text):
    cls={"met":"good","breached":"bad","pending":"warn","unknown":"warn",
         "validated":"good","telemetry_only":"warn","planned":"neutral"}.get(text,"neutral")
    return f'<span class="pill {cls}">{esc(text.replace("_"," "))}</span>'
def tabular(headers, rows):
    body="".join("<tr>"+"".join(f"<td>{cell}</td>" for cell in row)+"</tr>" for row in rows)
    if not body:body=f'<tr><td colspan="{len(headers)}">No records in this snapshot.</td></tr>'
    return '<div class="table-wrap"><table><thead><tr>'+"".join(f'<th scope="col">{esc(x)}</th>' for x in headers)+f'</tr></thead><tbody>{body}</tbody></table></div>'


def recommendations(r):
    o=r["overall"]; out=[]
    p1=[x for x in o["backlog"] if x["severity"]=="P1" and "breached" in (x["ack"],x["contain"])]
    if p1:
        out.append(("01","Critical backlog","Assign a named owner for "+", ".join(x["id"] for x in p1)
                    +"; request a documented containment plan and next update."))
    if r["weakest_containment"] and o["contain"]["breached"]:
        out.append(("02","Provider governance","Review containment misses with "+", ".join(r["weakest_containment"])
                    +". Verify case-level clock evidence and agree corrective actions; do not infer contract liability from this snapshot."))
    gaps=r["coverage_pairs"]-r["validated"]
    if gaps:
        out.append(("03","Detection assurance",f"Assign owners and validation dates for the {gaps} unvalidated provider/objective pairs. Run safe synthetic signal tests and retain evidence."))
    unknown=o["ack"]["unknown"]+o["contain"]["unknown"]
    missing=o["detection"]["unknown"]
    if unknown or missing:
        out.append(("04","Evidence quality",f"Reconcile {unknown} unknown SLA milestone(s) and {missing} case(s) without complete detection timestamps. Track provenance, not assumed passes or misses."))
    if not out:out.append(("01","Maintain oversight","Continue periodic case sampling and detection validation; no triggered exceptions in this snapshot."))
    return out


def render(r):
    o=r["overall"];ack=o["ack"];contain=o["contain"];d=o["detection"]
    names=r["providers"]
    kpis="".join([
        metric_card("Intake volume",str(o["count"]),"Cases in the reporting window"),
        metric_card("Acknowledgement SLA",pct(ack["rate"]),sla_bits(ack),"accent"),
        metric_card("Containment SLA",pct(contain["rate"]),sla_bits(contain),"accent"),
        metric_card("Open backlog",str(len(o["backlog"])),f'{sum(x["severity"]=="P1" for x in o["backlog"])} unresolved P1 cases',"risk"),
        metric_card("Validated coverage",pct(r["coverage_rate"]),f'{r["validated"]}/{r["coverage_pairs"]} provider/objective pairs'),
        metric_card("Signal → detection",mintext(d["p50"]),f'Median, {d["sample"]} complete · {d["unknown"]} missing'),
    ])
    compare=[]
    for p in r["provider_metrics"]:
        compare.append(f'<article class="provider"><div class="provider-top"><h3>{esc(p["name"])}</h3><span>{p["count"]} cases</span></div>'
              f'<div class="provider-line"><span>Acknowledgement SLA</span><b>{pct(p["ack"]["rate"])}</b></div>{bar(p["ack"]["rate"])}'
              f'<div class="detail">{esc(sla_bits(p["ack"]))}</div>'
              f'<div class="provider-line"><span>Containment SLA</span><b>{pct(p["contain"]["rate"])}</b></div>{bar(p["contain"]["rate"])}'
              f'<div class="detail">{esc(sla_bits(p["contain"]))}</div>'
              f'<dl><div><dt>Ack p50</dt><dd>{mintext(p["ack"]["p50"])}</dd></div><div><dt>Contain p90</dt><dd>{mintext(p["contain"]["p90"])}</dd></div><div><dt>Open</dt><dd>{len(p["backlog"])}</dd></div><div><dt>Validated</dt><dd>{pct(p["coverage_rate"])}</dd></div></dl></article>')
    timing=tabular(["Completed milestone","Sample","Median","p90"],[
        ["Signal → detection",str(d["sample"]),mintext(d["p50"]),mintext(d["p90"])],
        ["Intake → acknowledge",str(ack["sample"]),mintext(ack["p50"]),mintext(ack["p90"])],
        ["Intake → containment",str(contain["sample"]),mintext(contain["p50"]),mintext(contain["p90"])],
    ])
    coverage=tabular(["Control objective",*[names[p] for p in sorted(names)]],
                     [[esc(obj),*[badge(r["coverage"][(p,obj)]) for p in sorted(names)]] for obj in r["objectives"]])
    backlog=tabular(["Case","Provider","Priority","Age","Stage","Acknowledgement SLA","Containment SLA"],
        [[esc(x["id"]),esc(names[x["provider"]]),esc(x["severity"]),esc(age_text(x["age"])),
          esc(x["status"]),badge(x["ack"]),badge(x["contain"])] for x in o["backlog"]])
    exceptions=tabular(["Case","Provider","Priority","Stage","Exception"],
        [[esc(x["id"]),esc(names[x["provider"]]),esc(x["severity"]),esc(x["status"]),
          esc("; ".join(x["issues"]))] for x in o["exceptions"]])
    recs="".join(f'<li><span class="step">{esc(no)}</span><div><h3>{esc(title)}</h3><p>{esc(detail)}</p></div></li>' for no,title,detail in recommendations(r))
    targets=tabular(["Priority","Acknowledgement","Containment"],
                    [[sev, mintext(r["targets"][sev]["ack_min"]),mintext(r["targets"][sev]["contain_min"])] for sev in SEVERITIES])
    start=r["start"].strftime("%d %b %Y · %H:%M UTC")
    end=r["as_of"].strftime("%d %b %Y · %H:%M UTC")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SOC &amp; MSSP Performance | Synthetic portfolio lab</title>
<style>{STYLE}</style></head>
<body><header class="masthead"><div class="shell"><div class="eyebrow">PORTFOLIO LAB <span>•</span> EXECUTIVE SECURITY OPERATIONS</div>
<h1>SOC &amp; MSSP Performance</h1><p>Response accountability · detection assurance · executive governance</p>
<div class="header-meta"><span class="sample-chip">SYNTHETIC / NOT LIVE</span><span>{esc(start)} → {esc(end)}</span></div></div></header>
<main class="shell">
<section aria-labelledby="overview"><div class="section-heading"><div><p class="label">01 / SITUATION</p><h2 id="overview">Operational snapshot</h2></div><p>Comparable, explicit denominators</p></div><div class="grid">{kpis}</div></section>
<section aria-labelledby="actions"><div class="section-heading"><div><p class="label">02 / DECISIONS</p><h2 id="actions">Executive action queue</h2></div><p>Rules-based recommendations, not AI-generated assertions</p></div><ol class="actions">{recs}</ol></section>
<section aria-labelledby="provider"><div class="section-heading"><div><p class="label">03 / ACCOUNTABILITY</p><h2 id="provider">Provider comparison</h2></div><p>Synthetic contract targets; no vendor ranking claims</p></div><div class="providers">{''.join(compare)}</div></section>
<section class="split" aria-label="Detection and response measurement"><article><p class="label">04 / RESPONSIVENESS</p><h2>Time to milestone</h2><p class="sub">Completed observations only. Median and nearest-rank p90.</p>{timing}</article><article><p class="label">05 / ASSURANCE</p><h2>Detection coverage</h2><p class="sub">Validated = tested evidence for one expected provider/objective pair.</p>{coverage}</article></section>
<section aria-labelledby="backlog"><p class="label">06 / OPERATIONS</p><h2 id="backlog">Open case backlog ({len(o['backlog'])})</h2><p class="sub">Priority first, then oldest intake age, then case ID. Contained cases remain open until closure.</p>{backlog}</section>
<section aria-labelledby="exception"><p class="label">07 / QUALITY</p><h2 id="exception">SLA and evidence exceptions ({len(o['exceptions'])})</h2><p class="sub">Cases with at least one overdue/completed-late milestone or missing expected timestamps.</p>{exceptions}</section>
<section class="definitions" aria-labelledby="methods"><p class="label">08 / GOVERNANCE</p><h2 id="methods">Definitions &amp; thresholds</h2>
<div class="split"><article>{targets}<p class="sub">Illustrative coverage targets and continuous-clock SLAs. Not external standards or contractual commitments.</p></article>
<article><dl class="method"><dt>SLA rate</dt><dd>Met / (met + breached). A completed milestone at the target is met; an incomplete milestone is overdue only once the target has passed. Pending and unknown are excluded and displayed.</dd>
<dt>Elapsed time</dt><dd>Continuous UTC minutes. SLA clock starts at provider intake. Timing percentiles exclude incomplete records and include completed late records; missing evidence is not zero.</dd>
<dt>Coverage</dt><dd>Validated provider/objective pairs / all required pairs. A validation label refers to fictional testing evidence in the fixture, not production efficacy.</dd>
<dt>Reporting window</dt><dd>Intakes between the inclusive start and snapshot cutoff. Earlier backlog is outside this lab.</dd></dl></article></div>
<p class="caveat">AI-assisted demonstration using invented cases, providers and timestamps. No real incident data, employer information, external APIs, vendor guarantees or production performance claims. Small synthetic samples are illustrative only.</p></section>
</main><footer><div class="shell">SOC &amp; MSSP dashboard · Offline portfolio demonstration · AI-assisted synthetic demonstration</div></footer></body></html>"""


STYLE="""
:root{color-scheme:light;--ink:#172840;--muted:#556578;--border:#dce4eb;--navy:#152c46;--blue:#1f6e9c;--teal:#137d78;--white:#ffffff;--canvas:#f2f5f7}
*{box-sizing:border-box}body{margin:0;background:var(--canvas);color:var(--ink);font:15px/1.55 Inter,Arial,Helvetica,sans-serif}
.shell{max-width:1260px;padding:0 28px;margin:auto}.masthead{background:linear-gradient(119deg,#101e30,#193b59 68%,#174c58);color:#fff;padding:40px 0 36px;border-bottom:4px solid #63d0bf}.eyebrow,.label{font-size:11px;letter-spacing:.17em;font-weight:800;text-transform:uppercase}.eyebrow{color:#a4d9dd}.eyebrow span{padding:0 8px;color:#75e0ca}.masthead h1{font-size:clamp(31px,5vw,51px);letter-spacing:-.045em;margin:13px 0 2px;line-height:1.1}.masthead p{color:#d7e3eb;font-size:17px;margin:6px 0 22px}.header-meta{display:flex;gap:15px;align-items:center;flex-wrap:wrap;color:#e2edf1;font-size:13px}.sample-chip{font-size:10px;font-weight:800;letter-spacing:.12em;border:1px solid #86d1c8;border-radius:4px;padding:5px 8px;color:#c8f5ed}
main{padding-top:30px!important;padding-bottom:38px!important}section{margin:0 0 28px}.section-heading{display:flex;align-items:flex-end;justify-content:space-between;gap:20px;margin-bottom:10px}.section-heading>p,.sub{margin:3px 0 10px;color:var(--muted);font-size:13px}.label{margin:0;color:#2e777f}h2{font-size:24px;letter-spacing:-.03em;margin:2px 0 5px;line-height:1.3}h3{font-size:16px;margin:0}p{margin:0}
.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:13px}.metric{padding:17px 18px;background:#fff;border:1px solid var(--border);border-top:4px solid #b8cbd5;border-radius:8px;box-shadow:0 2px 6px #20354b08}.metric.accent{border-top-color:#319f9a}.metric.risk{border-top-color:#d78f47}.metric p{font-weight:650;color:#4e6277;font-size:13px}.metric strong{font-size:35px;letter-spacing:-.045em;display:block;margin:4px 0}.metric small{display:block;color:var(--muted);font-size:12px}
.actions{margin:0;padding:0;list-style:none;display:grid;grid-template-columns:1fr 1fr;gap:10px}.actions li{background:#e6f0f2;display:flex;gap:13px;border:1px solid #c6d9e0;padding:14px;border-radius:6px}.step{min-width:34px;height:29px;padding:4px 6px;background:#173f56;border-radius:4px;color:#fff;font-weight:800;text-align:center;font-size:12px}.actions p{color:#4b6270;font-size:13px;line-height:1.5;margin-top:4px}
.providers,.split{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}.provider,.split>article,.definitions{padding:19px;background:#fff;border:1px solid var(--border);border-radius:8px}.provider-top,.provider-line{display:flex;justify-content:space-between;align-items:center;gap:12px}.provider-top{margin-bottom:15px}.provider-top h3{font-size:20px}.provider-top span,.detail{font-size:12px;color:var(--muted)}.provider-line{font-weight:600;font-size:13px;margin:12px 0 6px}.track{height:10px;background:#e4edf0;border-radius:10px;overflow:hidden}.track span{display:block;height:100%;background:#258f90;border-radius:10px}.detail{margin-top:4px}.provider dl{display:grid;grid-template-columns:repeat(4,1fr);gap:7px;border-top:1px solid var(--border);margin:16px 0 0;padding-top:13px}.provider dt{color:var(--muted);font-size:11px}.provider dd{margin:2px 0;font-weight:700;font-size:14px}
.table-wrap{overflow:auto;background:#fff;border:1px solid var(--border);border-radius:7px}table{border-collapse:collapse;width:100%;text-align:left;white-space:normal;min-width:420px;font-size:13px}th{background:#e2edf0;font-size:11px;text-transform:uppercase;letter-spacing:.03em;text-align:left;color:#35566b;font-weight:800;padding:11px 12px}td{border-bottom:1px solid #e7edf1;padding:9px 12px;vertical-align:top}tr:last-child td{border-bottom:0}tbody tr:nth-child(even){background:#f8fafb}.pill{display:inline-flex;gap:5px;align-items:center;padding:3px 7px;border-radius:6px;font-size:11px;font-weight:700;white-space:nowrap}.pill.good{background:#d6eee6;color:#165d48}.pill.bad{background:#fce2df;color:#963729}.pill.warn{background:#fff0ce;color:#855b13}.pill.neutral{background:#e8edf0;color:#53687a}.definitions .split>article{padding:0;border:0}.method{margin:0}.method dt{font-weight:700;color:var(--ink)}.method dd{color:var(--muted);font-size:13px;margin:2px 0 10px}.caveat{padding:12px;background:#f4eee0;border-left:3px solid #cc9151;color:#6e532d;border-radius:4px;margin-top:14px;font-size:12px}footer{background:#142c46;color:#d9e8ef;padding:20px 0;font-size:12px}
@media(max-width:800px){.shell{padding:0 16px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.providers,.split,.actions{grid-template-columns:1fr}.section-heading{align-items:flex-start;flex-direction:column;gap:0}.section-heading>p{margin:0 0 8px}.metric strong{font-size:28px}.metric{padding:13px}.header-meta{font-size:12px}.section-heading h2,h2{font-size:21px}}@media(max-width:440px){.grid{grid-template-columns:1fr}.provider dl{grid-template-columns:repeat(2,minmax(0,1fr))}}@media print{body{background:white}.shell{max-width:none}.metric,.provider,.actions li,table{break-inside:avoid}.masthead{padding:14px 0;background:#193b59!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}section{break-inside:avoid}h1{font-size:28px!important}.table-wrap{overflow:visible}footer{display:none}}
"""


def render_svg(r):
    """Static GitHub README preview from the same report as the HTML."""
    o=r["overall"]; ack=o["ack"]; contain=o["contain"]; d=o["detection"]
    cards=[
        ("INTAKE VOLUME",str(o["count"]),"Cases in snapshot"),
        ("ACK SLA",pct(ack["rate"]),f"{ack['met']}/{ack['eligible']} eligible"),
        ("CONTAIN SLA",pct(contain["rate"]),f"{contain['met']}/{contain['eligible']} eligible"),
        ("OPEN BACKLOG",str(len(o["backlog"])),f'{sum(x["severity"]=="P1" for x in o["backlog"])} unresolved P1'),
        ("VALIDATED COVERAGE",pct(r["coverage_rate"]),f"{r['validated']}/{r['coverage_pairs']} expected pairs"),
        ("SIGNAL TO DETECTION",mintext(d["p50"]),f"Median · {d['sample']} complete"),
    ]
    groups=[]
    for i,(label,value,detail) in enumerate(cards):
        x=36+(i%3)*310; y=158+(i//3)*112
        groups.append(f'<rect x="{x}" y="{y}" width="294" height="96" rx="7" fill="#fff" stroke="#d0dce3"/>'
                      f'<rect x="{x}" y="{y}" width="294" height="4" rx="2" fill="#288b8a"/>'
                      f'<text x="{x+15}" y="{y+24}" class="label">{esc(label)}</text>'
                      f'<text x="{x+15}" y="{y+60}" class="value">{esc(value)}</text>'
                      f'<text x="{x+15}" y="{y+82}" class="details">{esc(detail)}</text>')
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 412" width="1000" height="412" role="img" aria-labelledby="title desc">
<title id="title">SOC and MSSP performance snapshot</title><desc id="desc">Synthetic demonstration with six headline metrics, derived from fictional data.</desc>
<style>text{{font-family:Arial,Helvetica,sans-serif;fill:#172840}}.label{{font-size:12px;font-weight:bold;letter-spacing:1px;fill:#436273}}.value{{font-size:34px;font-weight:bold}}.details{{font-size:13px;fill:#546577}}.header{{fill:#fff;font-size:34px;font-weight:bold}}.sub{{fill:#d7e3eb;font-size:14px}}.tag{{fill:#a4e6db;font-size:11px;font-weight:bold;letter-spacing:2px}}</style>
<rect width="1000" height="412" fill="#f2f5f7"/>
<rect width="1000" height="142" fill="#17354e"/>
<rect y="137" width="1000" height="5" fill="#63d0bf"/>
<text x="36" y="36" class="tag">PORTFOLIO LAB • SYNTHETIC / NOT LIVE</text>
<text x="36" y="78" class="header">SOC &amp; MSSP Performance</text>
<text x="36" y="112" class="sub">Response accountability · Detection assurance · Executive governance</text>
{''.join(groups)}
<text x="36" y="401" class="details">Fictional intake window: {esc(r["start"].strftime("%d %b %Y"))} – {esc(r["as_of"].strftime("%d %b %Y"))} · AI-assisted synthetic demonstration</text>
</svg>
"""


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input",type=Path,default=ROOT/"data"/"synthetic_soc.json")
    parser.add_argument("--output",type=Path,default=ROOT/"dashboard.html")
    parser.add_argument("--snapshot",type=Path,help="optional static SVG output path")
    args=parser.parse_args(argv)
    try:
        with args.input.open(encoding="utf-8") as f: raw=json.load(f,object_pairs_hook=json_pairs)
        r=report(raw); output=render(r)
        args.output.write_text(output,encoding="utf-8")
        snapshot=args.snapshot or (ROOT/"dashboard-preview.svg" if args.output==ROOT/"dashboard.html" else None)
        if snapshot is not None: snapshot.write_text(render_svg(r),encoding="utf-8")
    except (OSError,ValueError,TypeError,RecursionError) as exc:
        print(f"Dashboard not generated: {exc}",file=sys.stderr);return 1
    print(f"Wrote {args.output}: {r['overall']['count']} synthetic cases, "
          f"ack {pct(r['overall']['ack']['rate'])}, contain {pct(r['overall']['contain']['rate'])}.")
    return 0


if __name__=="__main__":sys.exit(main())
