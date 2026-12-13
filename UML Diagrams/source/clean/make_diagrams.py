"""Draws the CyberCortex AI UML diagrams as clean SVG and renders them to PNG."""
import os
import sys

from umlsvg import (Diagram, Box, klass, actor, usecase, action, decision, initial, final, flow_final,
                    component, assembly, node, artifact, MUTED, LINE, SOFT, WHITE)

SRC = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.abspath(os.path.join(SRC, "..", ".."))
only = set(sys.argv[1:])


def want(n): return not only or n in only


# =====================================================================
# 1. Sequence diagram
# =====================================================================
def sequence():
    d = Diagram(1720, 1130, "CyberCortex AI – Sequence Diagram (Incident Detection & Investigation)")
    xs = {"AN": 100, "LS": 290, "ING": 480, "COR": 670, "KG": 860, "PL": 1050, "SP": 1240, "INV": 1430, "DB": 1620}
    heads = {"LS": ":Log Source", "ING": ":Ingestion Service", "COR": ":Correlation Engine", "KG": ":Knowledge Graph",
             "PL": ":Planner Agent", "SP": ":Specialist Agents", "INV": ":Investigation Agent", "DB": ":Dashboard"}
    Y = lambda i: 190 + i * 44
    bottom = Y(20) + 30
    actor(d, xs["AN"], 70, "SOC Analyst")
    d.line([(xs["AN"], 175), (xs["AN"], bottom)], dash=True, color=MUTED)
    for k, label in heads.items():
        d.rect(xs[k] - 84, 82, 168, 46, fill=SOFT)
        d.text(xs[k], 105, label, 14, bold=True)
        d.line([(xs[k], 128), (xs[k], bottom)], dash=True, color=MUTED)

    # combined fragment
    fx, fy, fw, fh = 40, Y(4) - 8, 1650, Y(20) + 12 - (Y(4) - 8)
    d.rect(fx, fy, fw, fh, fill="none")
    d.poly([(fx, fy), (fx + 52, fy), (fx + 52, fy + 16), (fx + 42, fy + 26), (fx, fy + 26)], fill=SOFT)
    d.text(fx + 22, fy + 13, "alt", 14, bold=True)
    d.text(fx + 64, fy + 13, "[threat detected]", 13, anchor="start", italic=True)
    d.line([(fx, Y(18)), (fx + fw, Y(18))], dash=True)
    d.text(fx + 10, Y(18) + 14, "[else]", 13, anchor="start", italic=True)

    acts = [("ING", 0, 2), ("COR", 2, 6), ("KG", 5, 5), ("PL", 6, 15), ("SP", 7, 10), ("KG", 8, 9),
            ("INV", 11, 14), ("KG", 12, 13), ("DB", 15, 17), ("AN", 16, 17), ("COR", 19, 19)]
    for k, a, b in acts:
        d.rect(xs[k] - 7, Y(a) - 8, 14, Y(b) - Y(a) + (34 if a == b else 16), fill=WHITE)

    n = [0]

    def msg(a, b, i, label, ret=False):
        n[0] += 1
        x1, x2 = xs[a], xs[b]
        s = 7 if x2 > x1 else -7
        d.line([(x1 + s, Y(i)), (x2 - s, Y(i))], dash=ret, end="open" if ret else "filled")
        d.text((x1 + x2) / 2, Y(i) - 11, f"{n[0]}: {label}", 13, halo=True)

    def self_msg(a, i, label):
        n[0] += 1
        x = xs[a] + 7
        d.line([(x, Y(i)), (x + 38, Y(i)), (x + 38, Y(i) + 20), (x + 2, Y(i) + 20)], end="filled")
        d.text(x + 46, Y(i) + 9, f"{n[0]}: {label}", 13, anchor="start", halo=True)

    msg("LS", "ING", 0, "sendLogs(rawEvents)")
    self_msg("ING", 1, "parseAndNormalize()")
    msg("ING", "COR", 2, "forward(events)")
    self_msg("COR", 3, "correlate(events)")
    msg("COR", "KG", 5, "addEntities(incident)")
    msg("COR", "PL", 6, "newIncident(incident)")
    msg("PL", "SP", 7, "analyze(context)")
    msg("SP", "KG", 8, "queryRelations()")
    msg("KG", "SP", 9, "relatedEntities", ret=True)
    msg("SP", "PL", 10, "findings", ret=True)
    msg("PL", "INV", 11, "investigate(context)")
    msg("INV", "KG", 12, "findAttackPath()")
    msg("KG", "INV", 13, "attackPath", ret=True)
    msg("INV", "PL", 14, "explanation, actions", ret=True)
    msg("PL", "DB", 15, "publish(incident)")
    msg("DB", "AN", 16, "alert(incident)")
    msg("AN", "DB", 17, "review & submitFeedback()")
    self_msg("COR", 19, "markBenign()")
    d.save(SRC, f"{OUT}/1_sequence_diagram.png")


# =====================================================================
# 2. Class diagram
# =====================================================================
def class_diagram():
    d = Diagram(1820, 860, "CyberCortex AI – Class Diagram")
    log = klass(d, 40, 80, 230, "LogSource", ["- sourceId : String", "- type : String"], ["+ collectLogs() : List<Event>"])
    ev = klass(d, 340, 80, 250, "SecurityEvent",
               ["- eventId : String", "- timestamp : DateTime", "- srcIp : String", "- userId : String", "- eventType : String"],
               ["+ normalize() : void", "+ enrich() : void"])
    al = klass(d, 670, 80, 240, "Alert", ["- alertId : String", "- severity : int", "- confidence : float"], ["+ escalate() : void"])
    inc = klass(d, 1010, 80, 270, "Incident",
                ["- incidentId : String", "- title : String", "- status : Status", "- riskScore : float"],
                ["+ updateStatus(s : Status) : void"])
    an = klass(d, 1380, 80, 260, "Analyst", ["- analystId : String", "- name : String"],
               ["+ reviewIncident(i : Incident)", "+ giveFeedback() : void"])
    ce = klass(d, 340, 330, 250, "CorrelationEngine", ["- rules : List<Rule>"],
               ["+ correlate(events) : List<Alert>", "+ buildIncident(alerts) : Incident"])
    ap = klass(d, 670, 330, 240, "AttackPath", ["- steps : List<Entity>", "- likelihood : float"], ["+ visualize() : Graph"])
    ctx = klass(d, 1010, 330, 270, "IncidentContext", ["- findings : List<Finding>"],
                ["+ addFinding(f : Finding) : void", "+ getSummary() : String"])
    ex = klass(d, 1380, 330, 260, "Explanation", ["- reasons : List<String>", "- recommendations : List<String>"],
               ["+ generateReport() : Report"])
    ent = klass(d, 40, 540, 230, "Entity", ["- entityId : String", "- label : String"], [], abstract=True)
    kg = klass(d, 340, 540, 250, "KnowledgeGraph", [],
               ["+ addEntity(e : Entity) : void", "+ addRelation(a, b) : void", "+ findAttackPath(i) : AttackPath"])
    ag = klass(d, 1010, 540, 270, "Agent", ["- name : String"], ["+ analyze(ctx) : Finding"], abstract=True)

    def mult(x, y, t, anchor="middle"): d.text(x, y, t, 13, anchor=anchor)

    # associations (row 1)
    y = 125
    d.line([(log.x + log.w, y), (ev.x, y)], end="open"); d.text((log.x + log.w + ev.x) / 2, y - 14, "produces", 12, italic=True)
    mult(log.x + log.w + 10, y + 14, "1", "start"); mult(ev.x - 8, y + 14, "*", "end")
    d.line([(al.x, y), (ev.x + ev.w, y)], end="open"); d.text((al.x + ev.x + ev.w) / 2, y - 14, "based on", 12, italic=True)
    mult(al.x - 8, y + 14, "*", "end"); mult(ev.x + ev.w + 8, y + 14, "1..*", "start")
    d.line([(al.x + al.w, y), (inc.x, y)], end="odiamond")
    mult(al.x + al.w + 8, y + 14, "1..*", "start"); mult(inc.x - 22, y + 14, "1", "end")
    d.line([(an.x, y), (inc.x + inc.w, y)], end="open"); d.text((an.x + inc.x + inc.w) / 2, y - 14, "reviews", 12, italic=True)
    mult(an.x - 8, y + 14, "1", "end"); mult(inc.x + inc.w + 8, y + 14, "*", "start")
    # incident composition / associations (row 2)
    d.line([(ctx.cx, ctx.y), (ctx.cx, inc.y + inc.h)], end="diamond")
    mult(ctx.cx + 8, ctx.y - 12, "1", "start")
    d.line([(1050, inc.y + inc.h), (1050, 285), (ap.cx, 285), (ap.cx, ap.y)], end="open")
    d.text(920, 274, "has", 12, italic=True); mult(ap.cx + 8, ap.y - 12, "0..1", "start")
    d.line([(1240, inc.y + inc.h), (1240, 285), (ex.cx, 285), (ex.cx, ex.y)], end="open")
    d.text(1380, 274, "explained by", 12, italic=True); mult(ex.cx + 8, ex.y - 12, "0..1", "start")
    # dependencies
    d.line([(ce.cx, ce.y), (ce.cx, ev.y + ev.h)], dash=True, end="open"); d.text(ce.cx + 10, (ce.y + ev.y + ev.h) / 2, "«use»", 12, anchor="start", color=MUTED)
    d.line([(ce.x + ce.w, 360), (630, 360), (630, 190), (al.x, 190)], dash=True, end="open"); d.text(622, 300, "«create»", 12, anchor="end", color=MUTED)
    d.line([(kg.x + kg.w, 575), (ap.cx, 575), (ap.cx, ap.y + ap.h)], dash=True, end="open"); d.text(ap.cx + 8, 520, "«create»", 12, anchor="start", color=MUTED)
    d.line([(ag.cx, ag.y), (ag.cx, ctx.y + ctx.h)], dash=True, end="open"); d.text(ag.cx + 10, (ag.y + ctx.y + ctx.h) / 2, "«use»", 12, anchor="start", color=MUTED)
    d.line([(ag.x, 615), (kg.x + kg.w, 615)], dash=True, end="open"); d.text(800, 603, "«query»", 12, color=MUTED)
    # aggregation entity -> graph
    d.line([(ent.x + ent.w, 585), (kg.x, 585)], end="odiamond")
    mult(ent.x + ent.w + 8, 600, "*", "start"); mult(kg.x - 22, 600, "1", "end")

    # generalization trees
    def tree(parent, kids_x, w, y_kids, names):
        bar = parent.y + parent.h + 50
        for x, nm in zip(kids_x, names):
            klass(d, x, y_kids, w, nm)
            d.line([(x + w / 2, y_kids), (x + w / 2, bar)])
        d.line([(kids_x[0] + w / 2, bar), (kids_x[-1] + w / 2, bar)])
        d.line([(parent.cx, bar), (parent.cx, parent.y + parent.h)], end="hollow")

    tree(ent, [40, 185, 330, 475], 132, 770, ["User", "Device", "IPAddress", "MitreTechnique"])
    tree(ag, [640, 800, 960, 1120, 1280, 1440, 1600], 150, 770,
         ["PlannerAgent", "IdentityAgent", "NetworkAgent", "EndpointAgent", "ThreatIntelAgent", "TriageAgent", "InvestigationAgent"])
    d.save(SRC, f"{OUT}/2_class_diagram.png")


# =====================================================================
# 3. Component diagram
# =====================================================================
def component_diagram():
    d = Diagram(2040, 800, "CyberCortex AI – Component Diagram")
    c1 = component(d, 40, 170, 200, 110, "Log Connectors")
    c2 = component(d, 330, 170, 210, 110, "Ingestion Service")
    c3 = component(d, 630, 170, 210, 110, "Correlation Engine")
    c4 = component(d, 930, 110, 520, 350, "Multi-Agent Orchestrator", name_y=166)
    pl = component(d, 1070, 190, 240, 64, "Planner Agent", name_y=232)
    for i, nm in enumerate(["Identity Agent", "Network Agent", "Endpoint Agent", "Threat Intel Agent", "Triage Agent", "Investigation Agent"]):
        x = 950 + (i % 3) * 163
        y = 290 + (i // 3) * 78
        d.rect(x, y, 152, 60)
        d.text(x + 76, y + 30, nm, 13, bold=True)
        d.line([(pl.cx, pl.y + pl.h), (pl.cx, 276), (x + 76, 276), (x + 76, y)], dash=True, end="open") if i < 3 else None
    c5 = component(d, 1540, 170, 190, 110, "REST API Gateway")
    c6 = component(d, 1820, 170, 190, 110, "Web Dashboard")

    assembly(d, c1.x + c1.w, c2.x, 225, "right", "ILogIngest")
    assembly(d, c2.x + c2.w, c3.x, 225, "left", "IEventStream")
    assembly(d, c3.x + c3.w, c4.x, 225, "right", "IIncident")
    assembly(d, c4.x + c4.w, c5.x, 225, "left", "IAnalysisResult")
    assembly(d, c5.x + c5.w, c6.x, 225, "left", "REST API")

    b5 = component(d, 40, 640, 220, 96, "Threat Intel Adapter")
    b1 = component(d, 420, 640, 290, 96, "Log & Event Store", stereo="database", icon="db")
    b3 = component(d, 960, 640, 220, 96, "Knowledge Graph DB", stereo="database", icon="db")
    b4 = component(d, 1220, 640, 210, 96, "XAI Engine")
    b6 = component(d, 1530, 640, 210, 96, "Notification Service")

    def use(pts, lx, ly):
        d.line(pts, dash=True, end="open")
        d.text(lx, ly, "«use»", 12, anchor="start", color=MUTED)

    use([(470, c2.y + c2.h), (470, b1.y)], 478, 560)
    use([(660, c3.y + c3.h), (660, b1.y)], 668, 560)
    use([(360, c2.y + c2.h), (360, 688), (b5.x + b5.w, 688)], 368, 560)
    use([(1070, c4.y + c4.h), (1070, b3.y)], 1078, 560)
    use([(1325, c4.y + c4.h), (1325, b4.y)], 1333, 560)
    use([(1635, c5.y + c5.h), (1635, b6.y)], 1643, 560)
    use([(1565, c5.y + c5.h), (1565, 600), (1400, 600), (1400, b4.y)], 1440, 588)
    d.save(SRC, f"{OUT}/3_component_diagram.png")


# =====================================================================
# 5. Activity diagram (horizontal swimlanes)
# =====================================================================
def activity():
    d = Diagram(1500, 890, "CyberCortex AI – Activity Diagram (Threat Detection & Investigation)")
    lanes = [("Data Pipeline", 70, 300), ("Multi-Agent AI", 300, 590), ("SOC Analyst", 590, 860)]
    for name, y0, y1 in lanes:
        d.rect(30, y0, 1440, y1 - y0, fill="none")
        d.rect(30, y0, 46, y1 - y0, fill=SOFT)
        d.text(53, (y0 + y1) / 2, name, 15, bold=True, rotate=-90)

    def arrow(pts): d.line(pts, end="open")

    def guard(x, y, t, anchor="middle"): d.text(x, y, t, 12, anchor=anchor, italic=True, color=MUTED)

    # lane 1
    initial(d, 115, 185)
    a1 = action(d, 250, 185, 170, 52, "Collect security\nlogs")
    a2 = action(d, 450, 185, 160, 52, "Parse &\nnormalize")
    d1 = decision(d, 610, 185)
    x1 = action(d, 610, 105, 150, 40, "Discard event")
    flow_final(d, 730, 105)
    a3 = action(d, 790, 185, 180, 52, "Enrich & store\nevents")
    a4 = action(d, 1000, 185, 170, 52, "Correlate events\n(rules + ML)")
    d2 = decision(d, 1160, 185)
    x2 = action(d, 1160, 105, 150, 40, "Mark as benign")
    flow_final(d, 1280, 105)
    a5 = action(d, 1360, 185, 170, 52, "Construct\nincident")
    arrow([(126, 185), (a1.x, 185)])
    arrow([(a1.x + a1.w, 185), (a2.x, 185)])
    arrow([(a2.x + a2.w, 185), (588, 185)])
    arrow([(610, 163), (610, x1.y + x1.h)]); guard(618, 148, "[invalid]", "start")
    arrow([(x1.x + x1.w, 105), (718, 105)])
    arrow([(632, 185), (a3.x, 185)]); guard(656, 172, "[valid]")
    arrow([(a3.x + a3.w, 185), (a4.x, 185)])
    arrow([(a4.x + a4.w, 185), (1138, 185)])
    arrow([(1160, 163), (1160, x2.y + x2.h)]); guard(1168, 148, "[no threat]", "start")
    arrow([(x2.x + x2.w, 105), (1268, 105)])
    arrow([(1182, 185), (a5.x, 185)]); guard(1228, 172, "[threat]")

    # lane 2 (flows right to left)
    p = action(d, 1360, 445, 180, 56, "Planner Agent\ncreates plan")
    arrow([(1360, a5.y + a5.h), (1360, p.y)])
    d.rect(1176, 335, 8, 220, fill=LINE)
    arrow([(p.x, 445), (1184, 445)])
    ys = [355, 415, 475, 535]
    for yy, t in zip(ys, ["Identity Agent analysis", "Network Agent analysis", "Endpoint Agent analysis", "Threat Intel enrichment"]):
        b = action(d, 1010, yy, 210, 42, t, 13)
        arrow([(1176, yy), (b.x + b.w, yy)])
        arrow([(b.x, yy), (844, yy)])
    d.rect(836, 335, 8, 220, fill=LINE)
    t = action(d, 690, 445, 170, 56, "Triage: assign\nseverity")
    i = action(d, 470, 445, 190, 56, "Investigate &\nanalyse attack path")
    e = action(d, 240, 445, 200, 56, "Generate explanation\n& recommendations")
    arrow([(836, 445), (t.x + t.w, 445)])
    arrow([(t.x, 445), (i.x + i.w, 445)])
    arrow([(i.x, 445), (e.x + e.w, 445)])

    # lane 3
    r = action(d, 240, 725, 190, 56, "Review incident\non dashboard")
    arrow([(240, e.y + e.h), (240, r.y)])
    d3 = decision(d, 430, 725)
    arrow([(r.x + r.w, 725), (408, 725)])
    yb = action(d, 620, 665, 190, 52, "Respond & export\nreport")
    nb = action(d, 620, 785, 190, 52, "Mark as false\npositive")
    arrow([(430, 703), (430, 665), (yb.x, 665)]); guard(422, 684, "[true positive]", "end")
    arrow([(430, 747), (430, 785), (nb.x, 785)]); guard(422, 766, "[false positive]", "end")
    decision(d, 800, 725)
    arrow([(yb.x + yb.w, 665), (800, 665), (800, 703)])
    arrow([(nb.x + nb.w, 785), (800, 785), (800, 747)])
    f = action(d, 980, 725, 170, 52, "Submit feedback")
    u = action(d, 1210, 725, 220, 56, "Retrain models &\nupdate knowledge graph")
    arrow([(822, 725), (f.x, 725)])
    arrow([(f.x + f.w, 725), (u.x, 725)])
    final(d, 1390, 725)
    arrow([(u.x + u.w, 725), (1377, 725)])
    d.save(SRC, f"{OUT}/5_activity_diagram.png")


# =====================================================================
# 6. Use case diagram
# =====================================================================
def use_case():
    d = Diagram(1400, 860, "CyberCortex AI – Use Case Diagram")
    d.rect(330, 80, 730, 750, fill="none", sw=1.6)
    d.text(695, 108, "CyberCortex AI", 16, bold=True)
    rx = 140
    left = {k: usecase(d, 560, y, rx, 30 if "\n" not in k else 36, k) for k, y in [
        ("View Incident Dashboard", 170), ("Receive Alerts", 260), ("Investigate Incident", 350),
        ("Export Report", 440), ("Give Feedback", 530), ("Login", 650), ("Manage Users &\nData Sources", 750)]}
    va = usecase(d, 900, 350, 130, 36, "View Attack Path\n& Explanation")
    col = usecase(d, 900, 200, 130, 36, "Collect & Analyse\nSecurity Logs")

    an = actor(d, 170, 330, "SOC Analyst")
    ad = actor(d, 170, 650, "Administrator")
    ls = actor(d, 1250, 130, "Log Sources")
    ti = actor(d, 1250, 290, "Threat Intel Feeds")

    for k in ["View Incident Dashboard", "Receive Alerts", "Investigate Incident", "Export Report", "Give Feedback", "Login"]:
        d.line([(195, 365), left[k].l()])
    for k in ["Login", "Manage Users &\nData Sources"]:
        d.line([(195, 685), left[k].l()])
    d.line([(1225, 165), col.r()])
    d.line([(1225, 325), col.r()])
    d.line([left["Investigate Incident"].r(), va.l()], dash=True, end="open")
    d.text(735, 336, "«include»", 12, color=MUTED)
    d.save(SRC, f"{OUT}/6_use_case_diagram.png")


# =====================================================================
# 7. Deployment diagram
# =====================================================================
def deployment():
    d = Diagram(1880, 950, "CyberCortex AI – Deployment Diagram")

    def path(pts, label, lx, ly, anchor="middle"):
        d.line(pts, sw=1.6)
        d.text(lx, ly, label, 12, anchor=anchor, color=MUTED)

    ext = node(d, 880, 80, 540, 200, "External Services", "cloud")
    node(d, 905, 160, 240, 100, "Threat Intel Feeds", "service", fill=WHITE, side=SOFT)
    node(d, 1160, 160, 240, 100, "LLM API", "service", fill=WHITE, side=SOFT)

    lg = node(d, 40, 370, 300, 250, "Log Source Hosts", "device")
    artifact(d, 65, 460, 240, 58, "log-forwarder")
    artifact(d, 65, 535, 240, 58, "edr-agent")

    ing = node(d, 430, 370, 340, 250, "Ingestion Server", "server")
    node(d, 450, 450, 290, 155, "Python 3.10", "executionEnvironment", fill=WHITE, side=SOFT, depth=12)
    artifact(d, 470, 513, 250, 40, "ingestion-service")
    artifact(d, 470, 559, 250, 40, "enrichment-module")

    ai = node(d, 880, 340, 540, 310, "Analytics & AI Server", "server")
    node(d, 900, 420, 490, 215, "Python 3.10", "executionEnvironment", fill=WHITE, side=SOFT, depth=12)
    for i, nm in enumerate(["correlation-engine", "ml-detector", "agent-orchestrator", "xai-engine"]):
        artifact(d, 920 + (i % 2) * 235, 492 + (i // 2) * 70, 220, 58, nm)

    app = node(d, 1530, 370, 320, 250, "Application Server", "server")
    node(d, 1550, 450, 270, 155, "FastAPI / Nginx", "executionEnvironment", fill=WHITE, side=SOFT, depth=12)
    artifact(d, 1570, 513, 230, 40, "api-gateway")
    artifact(d, 1570, 559, 230, 40, "dashboard (React)")

    ws = node(d, 1530, 730, 320, 180, "Analyst Workstation", "device")
    node(d, 1555, 810, 260, 80, "Web Browser", "executionEnvironment", fill=WHITE, side=SOFT, depth=12)

    db = node(d, 430, 730, 990, 180, "Database Server", "server")
    for i, (nm, st) in enumerate([("PostgreSQL – Event DB", "database"), ("Neo4j – Knowledge Graph", "database"),
                                  ("Object Storage – Raw Logs", "database")]):
        node(d, 455 + i * 315, 810, 290, 80, nm, st, fill=WHITE, side=SOFT, depth=12)

    path([(lg.x + lg.w, 495), (ing.x, 495)], "«Syslog»", (lg.x + lg.w + ing.x) / 2, 480)
    path([(ing.x + ing.w, 495), (ai.x, 495)], "«REST»", (ing.x + ing.w + ai.x) / 2, 480)
    path([(ai.x + ai.w, 495), (app.x, 495)], "«REST»", (ai.x + ai.w + app.x) / 2, 480)
    path([(1130, ai.y), (1130, ext.y + ext.h)], "«HTTPS»", 1140, (ai.y + ext.y + ext.h) / 2, "start")
    path([(600, ing.y + ing.h), (600, db.y - 16)], "«JDBC / TCP»", 610, 678, "start")
    path([(1130, ai.y + ai.h), (1130, db.y - 16)], "«JDBC / Bolt»", 1140, 692, "start")
    path([(1680, app.y + app.h), (1680, ws.y - 16)], "«HTTPS»", 1690, 678, "start")
    d.save(SRC, f"{OUT}/7_deployment_diagram.png")


for name, fn in [("seq", sequence), ("class", class_diagram), ("comp", component_diagram),
                 ("act", activity), ("uc", use_case), ("dep", deployment)]:
    if want(name):
        fn()
