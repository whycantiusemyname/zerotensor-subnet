"""Draw the project gallery from the same public records used by the CLI."""
from math import cos, sin, pi
from pathlib import Path
import json
import random

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
S = 2
BG, FG, MUTE, LINE = "#090E1B", "#F4F7FA", "#A7B5CF", "#2A354D"
ICE, LIME, IRIS, CORAL = "#81E8FF", "#A7F8CE", "#AAACFF", "#FF9988"
FONT = Path("/usr/share/fonts/truetype/dejavu")
random.seed(699)


def text(x, y, label, size, color=FG, weight="normal", anchor="lt"):
    face = {"normal": "Sans", "bold": "Sans-Bold", "mono": "SansMono"}[weight]
    font = ImageFont.truetype(str(FONT / ("DejaVu" + face + ".ttf")), size*S)
    box = draw.textbbox((x*S, y*S), label, font=font, anchor=anchor)
    assert box[0] >= 0 and box[2] <= 1920*S and box[3] < 1080*S, label
    draw.text((x*S,y*S), label, font=font, fill=color, anchor=anchor)


def stroke(points, color=LINE, width=1):
    draw.line([(int(x*S), int(y*S)) for x,y in points], fill=color, width=round(width*S), joint="curve")


def dot(x, y, r, color):
    draw.ellipse(((x-r)*S, (y-r)*S, (x+r)*S, (y+r)*S), fill=color)


def frame(index, topic):
    global img, draw
    img = Image.new("RGB", (1920*S,1080*S), BG)
    draw = ImageDraw.Draw(img)
    for i in range(3):
        x = 92 + 11*i
        stroke([(x,88),(x+14,61)], [ICE,LIME,IRIS][i], 6)
    text(158,60,"ZeroTensor",32,FG,"bold")
    text(960,65,topic.upper(),23,MUTE,"mono","mt")
    text(1820,65,"BITTENSOR    /    TESTNET 699",23,ICE,"mono","rt")
    stroke([(92,126),(1828,126)])
    stroke([(92,958),(1828,958)])
    text(92,998,"BUILD A SUBNET    /    TRACK 01",22,MUTE,"mono")
    text(1828,998,"ZEROTENSOR    +    0"+str(index)+"   /   04",22,MUTE,"mono","rt")


def export(name):
    img.resize((1920,1080), Image.Resampling.LANCZOS).save(ASSETS / (name+".png"))


def knot(cx, cy, scale):
    # Depth-sorted strands of a twisted toroidal surface.
    strands = []
    for i in range(78):
        a = 2*pi*i/78
        pts = []
        for j in range(481):
            t = j*pi/240
            rr = 276 + 99*cos(3*t+.5) + 65*cos(a+3*t)
            x = rr*cos(2*t)
            y = rr*sin(2*t)
            z = 138*sin(3*t+.5) + 77*sin(a+3*t)
            yp = .78*y-.626*z
            depth = .626*y+.78*z
            xp, yp = .924*x-.383*yp, .383*x+.924*yp
            pts.append((cx+scale*xp, cy+scale*yp, depth))
        for j in range(0,480,4):
            depth = pts[j+2][2]
            alpha = (1+sin(a+3*j*pi/240+1))/2
            q = (1+cos(j*pi/240+1.4))/2
            rgb = (122+37*q,242-91*q,230+25*q)
            light = (.58+.42*alpha)*(.67+.001*depth)
            col = tuple(min(255,int(k*light)) for k in rgb)
            strands.append((depth,[(x,y) for x,y,_ in pts[j:j+5]],col))
    for _, pts, col in sorted(strands):
        stroke(pts, col, 1.5)
    for _,pts,col in random.sample(strands,75):
        dot(*pts[2],random.choice((1.5,2,3)),col)


def cover():
    frame(1,"Verifiable ML inference")
    for i in range(24):
        for j in range(20):
            dot(982+i*36,186+j*36,1.1,LINE)
    knot(1396,540,.945)
    text(92,254,"A PROOF FOR EVERY DECISION",28,LIME,"mono")
    text(86,332,"ZeroTensor",139,FG,"bold")
    text(93,531,"Miners prove a model’s output.",47)
    text(93,605,"Validators reward verified work.",47,ICE)
    text(94,769,"An auditor can check the result without the raw",30,MUTE)
    text(94,818,"features. The gateway and prover see the input.",30,MUTE)
    export("01_zerotensor")
    # A separate geometric brand illustration for the responsive site.
    global img, draw
    img = Image.new("RGB", (1920*S,1080*S), BG)
    draw = ImageDraw.Draw(img)
    knot(960,540,1.14)
    img.crop((420*S,0,1500*S,1080*S)).resize((960,960),Image.Resampling.LANCZOS).save(ROOT / "site" / "knot.png")


def economics():
    frame(2,"Incentive design")
    data = json.loads((ASSETS / "redteam_metrics.json").read_text())["sybil_curve"]
    text(88,192,"What if one miner splits into eight?",78,FG,"bold")
    text(93,315,"Eight tasks, one four-task competitor and a fixed compute budget.",37,MUTE)
    text(93,465,"REWARD SHARE",24,MUTE,"mono")
    text(90,533,f"{data['zerotensor_capture_pct'][0]}%",93,ICE,"bold")
    text(95,669,"One identity",32)
    text(95,746,"Each split must clear the",29,MUTE)
    text(95,791,"same 1.5-task threshold.",29,MUTE)
    for x, col, label in [(795,ICE,"ZeroTensor"),(1190,IRIS,"Equal share per identity")]:
        stroke([(x,438),(x+52,438)],col,6)
        text(x+72,425,label,27,col)
    for k in (0,25,50,75,100):
        y=832-3.05*k
        text(722,y-10,f"{k}%",22,MUTE,"mono","rt")
        stroke([(758,y),(1818,y)])
    for key,col in (("naive_tie_share_pct",IRIS),("zerotensor_capture_pct",ICE)):
        points=[(803+i*318,832-3.05*v) for i,v in enumerate(data[key])]
        stroke(points,col,6)
        for i,(x,y) in enumerate(points):
            dot(x,y,12,BG)
            dot(x,y,8,col)
            if i in (0,3):
                text(x,y-39,f"{data[key][i]:g}%",25,col,"bold","mt")
    for i,m in enumerate(data["sybil_splits"]):
        text(803+i*318,875,f"{m} ID" + ("s" if m>1 else ""),25,MUTE,"mono","mt")
    export("02_incentives")


def chain():
    frame(3,"Testnet evidence")
    data = json.loads((ROOT/"receipts/testnet_netuid_699_epoch3_reveal.json").read_text())
    text(88,191,"Two validators. One weight vector.",79,FG,"bold")
    text(94,313,"Three miner processes and two validator clients ran on one host.",37,MUTE)
    text(96,462,"EPOCH 2    /    EMISSION  (α)",24,ICE,"mono")
    text(96,520,"Block 8,627,241",34,FG,"bold")
    for i,(role,value,color) in enumerate([("01    Optimized","136.4049",LIME),("02    Baseline","11.1959",FG),("03    Copied proof","0.0000",CORAL)]):
        y=633+i*80
        text(96,y,role,32)
        text(742,y,value,32,color,"mono","rt")
        stroke([(96,y+51),(742,y+51)])
    stroke([(846,448),(846,855)])
    text(936,462,"EPOCH 3    /    REVEALED WEIGHTS",24,ICE,"mono")
    text(936,520,"Block 8,640,969",34,FG,"bold")
    for i,uid in enumerate((0,2)):
        n=data["neurons"][uid]
        y=626+115*i
        text(936,y,"UID "+str(uid),30,MUTE,"mono")
        text(1112,y,str(n["weights"]),31,FG,"mono")
        stroke([(936,y+63),(1745,y+63)],LIME,16)
        stroke([(1710,y+63),(1745,y+63)],IRIS,16)
    text(95,895,"At the later snapshot all four UIDs were registered but inactive. Nodes run on demand.",28,MUTE)
    export("03_testnet")


def pilots():
    frame(4,"From testnet to a pilot")
    text(88,190,"Start with a phishing check.",82,FG,"bold")
    text(94,314,"A wallet team could issue a receipt for each risk decision.",38,MUTE)
    metrics=json.loads((ASSETS/"model_metrics.json").read_text())[2]
    text(95,478,"HELD-OUT ACCURACY",24,LIME,"mono")
    text(88,542,f"{metrics['test_accuracy_pct']}%",115,FG,"bold")
    text(95,732,"UCI Phishing Websites",36,ICE)
    text(95,798,f"{metrics['n_test']:,} examples in one test split",28,MUTE)
    for i,(num,title,body) in enumerate([
        ("01","Run alongside the existing filter","Compare false alarms, cost and latency on public data."),
        ("02","Anchor a receipt hash","Two hashes recorded on Subtensor EVM testnet 945."),
        ("03","Test whether buyers need it","One test fee split 80 / 15 / 5. No live billing or burn.")]):
        y=461+i*151
        stroke([(793,y),(1827,y)])
        text(797,y+39,num,27,IRIS,"mono")
        text(898,y+33,title,37,FG,"bold")
        text(898,y+94,body,29,MUTE)
    export("04_pilot")


if __name__ == "__main__":
    cover()
    economics()
    chain()
    pilots()
