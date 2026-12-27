"""Writes crates/dirtls/src/names.bin: how often a character follows two others in host names.

Usage: python3 names.py <geosite.dat> <names.bin>
"""

import collections
import math
import re
import sys
import zlib

ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789-._$"
END = len(ALPHABET) - 1
SIZE = len(ALPHABET)
PREFIXES = """www api cdn img static assets images media video login accounts auth mail docs blog
app m edge cloud store shop update download gateway stream""".split()
SITES = """google.com googleapis.com gstatic.com googleusercontent.com googlevideo.com youtube.com
ytimg.com doubleclick.net github.com githubusercontent.com cloudfront.net amazonaws.com
azureedge.net cloudflare.com microsoft.com windows.net office.com live.com bing.com akamaized.net
akamai.net fastly.net discord.com discordapp.com steampowered.com steamstatic.com nflxvideo.net
netflix.com wikipedia.org wikimedia.org instagram.com facebook.com fbcdn.net whatsapp.net
telegram.org anthropic.com openai.com reddit.com redd.it spotify.com scdn.co apple.com icloud.com
yahoo.com twimg.com x.com licdn.com twitch.tv aliyuncs.com alicdn.com bilibili.com hdslb.com
taobao.com baidu.com zhihu.com 163.com qq.com jd.com""".split()


def varint(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            return value, at


def fields(data):
    at = 0
    while at < len(data):
        key, at = varint(data, at)
        value, at = varint(data, at)
        if key & 7 == 2:
            value, at = data[at : at + value], at + value
        yield key >> 3, value


def read(path):
    hosts, roots = set(), set()
    for _, site in fields(open(path, "rb").read()):
        for number, domain in fields(site):
            if number != 2:
                continue
            kind, name = 0, ""
            for number, value in fields(domain):
                if number == 1:
                    kind = value
                elif number == 2:
                    name = value.decode("utf-8", "ignore").lower()
            if re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+", name) and kind in (2, 3):
                (hosts if kind == 3 or name.count(".") > 1 else roots).add(name)
    return sorted(hosts), sorted(roots)


def train(names):
    counts = [collections.defaultdict(lambda: [0] * SIZE) for _ in range(3)]
    for name in names:
        text = [END, END] + [ALPHABET.index(c) for c in reversed(name)] + [END]
        for i in range(2, len(text)):
            for order in range(3):
                counts[order][tuple(text[i - order : i])][text[i]] += 1
    table = bytearray()
    for first in range(SIZE):
        for second in range(SIZE):
            chance = [1 / SIZE] * SIZE
            for order, context in enumerate([(), (second,), (first, second)]):
                seen = counts[order].get(context, [0] * SIZE)
                total = sum(seen) + 4
                chance = [(n + 4 * p) / total for n, p in zip(seen, chance)]
            top = max(chance)
            table += bytes(max(1, round(255 * p / top)) for p in chance)
    return bytes(table)


def size(table, name):
    text = [END, END] + [ALPHABET.index(c) for c in reversed(name)] + [END]
    bits = 0
    for i in range(2, len(text)):
        at = (text[i - 2] * SIZE + text[i - 1]) * SIZE
        row = table[at : at + SIZE]
        bits += math.log2(sum(row) / row[text[i]])
    return bits / 8


def main():
    hosts, roots = read(sys.argv[1])
    common = [f"{prefix}.{site}" for prefix in PREFIXES for site in SITES]
    names = hosts + ["www." + root for root in roots] + common
    half = [zlib.crc32(name.encode()) & 1 for name in names]
    table = train([name for name, test in zip(names, half) if not test])
    for label, group in (("hosts", hosts), ("www", ["www." + root for root in roots])):
        group = [name for name in group if zlib.crc32(name.encode()) & 1][:4000]
        sizes = [size(table, name) for name in group]
        for limit in (9, 21, 25):
            print(f"{label}: {sum(n <= limit for n in sizes) / len(sizes):.1%} fit in {limit} bytes")
    open(sys.argv[2], "wb").write(train(names))


main()
