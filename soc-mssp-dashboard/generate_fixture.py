"""Construct reproducible, entirely fictional SOC and MSSP data."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
AS_OF = datetime(2026, 4, 15, 12, tzinfo=timezone.utc)
START = datetime(2026, 4, 8, 12, tzinfo=timezone.utc)

def z(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt is not None else None

# Opened minutes before the snapshot; time offsets are minutes from intake.
# signal -> detect -> intake -> acknowledge -> contain -> close.
# None on a completed milestone is an intentional data-quality defect.
rows = [
    # provider, severity, age, signal lead, detect lead, ack, contain, close, status, use case
    ("A","P1",9900,28,7,8,74,150,"closed","Endpoint behavior"),
    ("A","P2",9100,60,10,30,220,650,"closed","Identity anomaly"),
    ("B","P1",8620,40,15,21,135,440,"closed","Endpoint behavior"),
    ("B","P3",8360,110,30,100,1000,2100,"closed","Network activity"),
    ("A","P2",7900,18,6,60,480,660,"closed","Cloud control change"),
    ("B","P2",7410,80,15,95,510,670,"closed","Identity anomaly"),
    ("A","P3",7100,200,30,55,300,550,"closed","Network activity"),
    ("A","P1",6550,40,4,15,120,240,"closed","Endpoint behavior"),
    ("B","P3",6000,110,20,240,1441,2750,"closed","Data protection"),
    ("B","P2",5220,50,15,None,265,440,"closed","Cloud control change"),
    ("A","P2",4650,45,10,18,None,300,"closed","Identity anomaly"),
    ("B","P1",4260,45,15,14,63,330,"closed","Endpoint behavior"),
    ("A","P3",3960,75,20,210,1220,1870,"closed","Data protection"),
    ("B","P2",2800,None,None,40,422,630,"closed","Network activity"),
    ("A","P1",2600,43,10,6,60,300,"closed","Endpoint behavior"),
    ("B","P3",1600,120,20,280,None,None,"acknowledged","Network activity"),
    ("A","P2",735,37,10,35,None,None,"acknowledged","Cloud control change"),
    ("B","P1",240,30,7,None,None,None,"new","Endpoint behavior"),
    ("A","P1",80,24,7,12,70,None,"contained","Identity anomaly"),
    ("B","P2",58,33,5,22,None,None,"acknowledged","Identity anomaly"),
    ("A","P3",130,36,8,None,None,None,"new","Data protection"),
    ("A","P2",180,36,8,44,155,None,"contained","Cloud control change"),
    ("B","P1",10,24,3,None,None,None,"new","Endpoint behavior"),
    ("B","P2",1440,100,18,16,None,None,"acknowledged","Cloud control change"),
]

def make():
    incidents = []
    for num, (provider, severity, age, signal, detect, ack, contain, close, status, uc) in enumerate(rows, 1):
        opened = AS_OF - timedelta(minutes=age)
        before = lambda n: z(opened - timedelta(minutes=n)) if n is not None else None
        after = lambda n: z(opened + timedelta(minutes=n)) if n is not None else None
        incidents.append({
            "case_id": f"LAB-{num:03}", "provider": provider, "severity": severity,
            "use_case": uc, "status": status, "signal_at": before(signal),
            "detected_at": before(detect), "opened_at": z(opened),
            "ack_at": after(ack), "contain_at": after(contain), "closed_at": after(close),
        })
    objectives = ["Endpoint behavior","Identity anomaly","Cloud control change",
                  "Network activity","Data protection","Privileged access"]
    coverage = []
    states = {"A": ["validated","validated","validated","validated","telemetry_only","planned"],
              "B": ["validated","validated","telemetry_only","validated","planned","telemetry_only"]}
    for provider, status_values in sorted(states.items()):
        for objective, status in zip(objectives, status_values):
            coverage.append({"provider": provider, "objective": objective, "status": status})
    return {
        "schema_version": 1, "window_start": z(START), "as_of": z(AS_OF),
        "providers": [{"id":"A","name":"Provider A"}, {"id":"B","name":"Provider B"}],
        "targets": {"P1":{"ack_min":15,"contain_min":120},
                    "P2":{"ack_min":60,"contain_min":480},
                    "P3":{"ack_min":240,"contain_min":1440}},
        "objectives": objectives, "coverage": coverage, "incidents": incidents,
    }

if __name__ == "__main__":
    target=ROOT/"data"/"synthetic_soc.json"
    target.write_text(json.dumps(make(), indent=2, sort_keys=True)+"\n", encoding="utf-8")
    print(f"Generated {target.name}: {len(rows)} fictional records")
