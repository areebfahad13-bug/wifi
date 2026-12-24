"""Overlap-weighted channel congestion. 5 GHz counts co-channel APs only; channel width is ignored."""
CH24 = list(range(1, 14))
CH5 = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165]

def analyze(aps):
    g24 = {c: round(sum(1 - abs(c - a["channel"]) / 5 for a in aps
                        if a["band"] == "2.4" and abs(c - a["channel"]) < 5), 2) for c in CH24}
    g5 = {c: float(sum(a["band"] == "5" and a["channel"] == c for a in aps)) for c in CH5}
    rec24 = min((1, 6, 11), key=g24.get)
    rec5 = min((36, 40, 44, 48, 149, 153, 157, 161, 165), key=g5.get)
    peak = max([("2.4", c, v) for c, v in g24.items()] + [("5", c, v) for c, v in g5.items()], key=lambda x: x[2])
    return {"band24": g24, "band5": g5, "recommended24": rec24, "recommended5": rec5,
            "most_congested": {"band": peak[0], "channel": peak[1], "score": peak[2]} if peak[2] else None,
            "recommended": rec5 if peak[0] == "5" else rec24}
