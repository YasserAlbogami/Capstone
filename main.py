
from fastapi import FastAPI, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
from database import SessionLocal
from models import Packet

app = FastAPI()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@app.get("/attacks")
def read_attacks(db: Session = Depends(get_db)):
    packets = db.query(Packet).all()
    return packets

@app.get("/attacks/analysis")
def read_attack_analysis(db: Session = Depends(get_db)):
    attack_counts = db.query(Packet.attack_type, func.count(Packet.id)).group_by(Packet.attack_type).all()
    awid3_attack_types = [
        "Deauth", "SSDP", "Evil_Twin", "(Re)Assoc", "RogueAP", "Krack"
    ]

    attack_dict = {attack_type: 0 for attack_type in awid3_attack_types}
    for attack_type, count in attack_counts:
        attack_dict[attack_type] = count

    return attack_dict


@app.get("/top-offenders")
def top_offenders(db: Session = Depends(get_db)):
    offenders = db.query(Packet.wlan_sa, func.count(Packet.id)).group_by(Packet.wlan_sa).order_by(func.count(Packet.id).asc()).all()
    return offenders

@app.get("/channel-usage")
def channel_usage(db: Session = Depends(get_db)):
    channel_usage = db.query(Packet.radiotap_channel_freq, func.count(Packet.id)).group_by(Packet.radiotap_channel_freq).order_by(func.count(Packet.id).asc()).all()
    return channel_usage


@app.get("/heatmap-attack")
def heatmap_attack(db: Session = Depends(get_db)):
    from sqlalchemy import cast, text
    results = db.query(
        func.extract('dow', func.to_timestamp(Packet.timestamp)).label('day'),
        func.extract('hour', func.to_timestamp(Packet.timestamp)).label('hour'),
        func.count(Packet.id).label('intensity')
    ).group_by('day', 'hour').all()

    day_map = {0: 'Sun', 1: 'Mon', 2: 'Tue', 3: 'Wed', 4: 'Thu', 5: 'Fri', 6: 'Sat'}
    heatmap = {day: [{'hour': h, 'intensity': 0} for h in range(24)] for day in day_map.values()}

    for day, hour, intensity in results:
        day_name = day_map.get(int(day), str(int(day)))
        heatmap[day_name][int(hour)]["intensity"] = int(intensity)

    output = [
        {'day': day, 'hours': hours}
        for day, hours in heatmap.items()
    ]
    return output
