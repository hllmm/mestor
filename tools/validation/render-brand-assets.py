"""Render platform icon derivatives from the checked-in MesTor SVG."""

import argparse
from copy import deepcopy
from pathlib import Path
import struct
import subprocess
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[2]
UI = ROOT / "crates/platform-probe/ui"
ANDROID = ROOT / "apps/android/android/src/main/res"
SVG = "http://www.w3.org/2000/svg"
ANDROID_NS = "http://schemas.android.com/apk/res/android"
ET.register_namespace("", SVG)
ET.register_namespace("android", ANDROID_NS)


def write(path, contents):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(contents)


def png(renderer, svg, size):
    return subprocess.run(
        [renderer, "-w", str(size), "-h", str(size)],
        input=svg, stdout=subprocess.PIPE, check=True,
    ).stdout


def render_windows(renderer, original):
    sizes = (16, 24, 32, 48, 64, 128, 256)
    frames = [png(renderer, original, size) for size in sizes]
    index = bytearray(struct.pack("<HHH", 0, 1, len(frames)))
    offset = 6 + 16 * len(frames)
    for size, frame in zip(sizes, frames):
        index.extend(
            struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(frame), offset)
        )
        offset += len(frame)
    write(UI / "mestor.ico", bytes(index) + b"".join(frames))


def render_android(renderer, original):
    source = ET.fromstring(original)
    definition = source.find(f"{{{SVG}}}defs")
    artwork = source.find(f"{{{SVG}}}g")
    marks = {
        path.attrib["id"]: path
        for path in artwork.findall(f"{{{SVG}}}path")
        if "id" in path.attrib
    }
    layers = ("shield-purple", "onion-sprout", "groove-color", "onion-layers")

    background = ET.Element(f"{{{SVG}}}svg", {"viewBox": "0 0 1254 1254"})
    background.append(deepcopy(definition))
    background.extend(deepcopy(rect) for rect in artwork.findall(f"{{{SVG}}}rect"))
    foreground = ET.Element(f"{{{SVG}}}svg", {"viewBox": "0 0 1254 1254"})
    foreground.append(deepcopy(definition))
    # Centre the emblem inside Android's unmasked 66 dp safe area.
    group = ET.SubElement(
        foreground, f"{{{SVG}}}g",
        {"transform": "translate(627 627) scale(.67) translate(-624 -571)"},
    )
    group.extend(deepcopy(marks[name]) for name in layers)
    for name, layer in (("background", background), ("foreground", foreground)):
        write(
            ANDROID / "drawable-xxxhdpi" / f"mestor_launcher_{name}.png",
            png(renderer, ET.tostring(layer), 432),
        )

    def android(**properties):
        return {f"{{{ANDROID_NS}}}{name}": value for name, value in properties.items()}

    notification = ET.Element(
        "vector", android(width="24dp", height="24dp", viewportWidth="1254", viewportHeight="1254")
    )
    centered = ET.SubElement(notification, "group", android(translateX="3", translateY="56"))
    for name in ("shield-purple", "onion-sprout", "onion-layers"):
        properties = android(fillColor="#FFFFFFFF", pathData=marks[name].attrib["d"])
        if marks[name].get("fill-rule") == "evenodd":
            properties.update(android(fillType="evenOdd"))
        ET.SubElement(centered, "path", properties)
    ET.indent(notification, space="    ")
    write(
        ANDROID / "drawable/mestor_notification.xml",
        ET.tostring(notification, encoding="utf-8", xml_declaration=True) + b"\n",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--renderer", default="rsvg-convert")
    args = parser.parse_args()
    original = (UI / "mestor-logo.svg").read_bytes()
    render_windows(args.renderer, original)
    render_android(args.renderer, original)


if __name__ == "__main__":
    main()
