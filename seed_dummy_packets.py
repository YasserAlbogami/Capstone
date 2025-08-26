from database import SessionLocal
from models import Packet
import time

db = SessionLocal()

attacker_mac = "AA:BB:CC:DD:EE:FF"
normal_mac = "11:22:33:44:55:66"
now = time.time()


# Insert 1010 packets from attacker
for i in range(1010):
    pkt = Packet(
        timestamp=now - i * 3600,
        frame_time_delta=0.1,
        frame_time_epoch=now - i * 3600,
        frame_number=i,
        frame_len=1500,
        radiotap_datarate=54.0,
        radiotap_dbm_antsignal=-40.0,
        radiotap_channel_freq=2412.0,
        radiotap_mactime=123456.0,
        wlan_duration=0.2,
        wlan_fc_type=0,
        wlan_fc_subtype=8,
        wlan_bssid="FF:EE:DD:CC:BB:AA",
        wlan_sa=attacker_mac,
        wlan_da=normal_mac,
        label=1,
        proba_attack=0.95,
        attack_type="Deauth"
    )
    db.add(pkt)

# Insert 5 packets from normal user
for i in range(5):
    pkt = Packet(
        timestamp=now - i * 3600,
        frame_time_delta=0.1,
        frame_time_epoch=now - i * 3600,
        frame_number=i+10,
        frame_len=1500,
        radiotap_datarate=54.0,
        radiotap_dbm_antsignal=-40.0,
        radiotap_channel_freq=2412.0,
        radiotap_mactime=123456.0,
        wlan_duration=0.2,
        wlan_fc_type=0,
        wlan_fc_subtype=8,
        wlan_bssid="FF:EE:DD:CC:BB:AA",
        wlan_sa=normal_mac,
        wlan_da=attacker_mac,
        label=0,
        proba_attack=0.05,
        attack_type="Normal"
    )
    db.add(pkt)

db.commit()
db.close()
print("Dummy packets inserted.")
