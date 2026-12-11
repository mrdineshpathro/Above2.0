from __future__ import annotations

from above.intelligence.machine_learning import TrafficAnomalyModel, TrafficWindow


def test_ml_model_trains_and_scores():
    model = TrafficAnomalyModel(contamination=0.1, min_samples=20, random_state=42)
    # Normal traffic
    for i in range(25):
        model.add_window(TrafficWindow(packets=100+i, bytes=10000+i*10, unique_src_ips=5, unique_dst_ips=5, arp_count=1, dns_count=2, tcp_count=50))
    assert model.can_train()
    assert model.train() is True
    # Score a normal-ish window
    result = model.score(TrafficWindow(packets=110, bytes=11000, unique_src_ips=5, unique_dst_ips=5, arp_count=1, dns_count=2, tcp_count=55))
    assert result is not None
    assert "is_anomaly" in result
    assert "anomaly_score" in result

    # Score an anomalous window
    result2 = model.score(TrafficWindow(packets=10000, bytes=1000000, unique_src_ips=500, unique_dst_ips=500, arp_count=2000, dns_count=0, tcp_count=0))
    assert result2 is not None
    assert isinstance(result2["is_anomaly"], bool)
