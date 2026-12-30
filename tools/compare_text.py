#!/usr/bin/env python3
import re
from collections import Counter

def load_text_syms(path):
    syms = set()
    types = Counter()
    with open(path) as f:
        for line in f:
            parts = line.strip().split()
            if len(parts) < 3:
                continue
            addr, typ, name = parts[0], parts[1], parts[2]
            if name.startswith("$"):
                continue
            types[typ] += 1
            if typ in ("T", "t", "W", "w"):
                syms.add(name)
    return syms, types

def norm(name):
    return re.sub(r"\.(isra|constprop|part)\.\d+$", "", name)

import argparse
ap = argparse.ArgumentParser(description="Compare text symbols of a source-built kernel with the stock kernel.")
ap.add_argument("--stock-kallsyms", required=True)
ap.add_argument("--system-map", required=True)
args = ap.parse_args()
stock_t, stock_types = load_text_syms(args.stock_kallsyms)
gpl_t, gpl_types = load_text_syms(args.system_map)

print("Stock symbol types:", dict(stock_types))
print("GPL   symbol types:", dict(gpl_types))

sn = {norm(s) for s in stock_t}
gn = {norm(s) for s in gpl_t}

print(f"\nText symbols (T/t/W/w):")
print(f"  Stock: {len(stock_t)} (norm {len(sn)})")
print(f"  GPL  : {len(gpl_t)} (norm {len(gn)})")
print(f"  Common exact: {len(stock_t & gpl_t)} ({100*len(stock_t & gpl_t)/len(stock_t):.2f}%)")
print(f"  Common norm : {len(sn & gn)} ({100*len(sn & gn)/len(sn):.2f}%)")
print(f"  Only in stock (missing from GPL): {len(sn - gn)}")
print(f"  Only in GPL   (extra vs stock)  : {len(gn - sn)}")

only_stock = sorted(sn - gn)
only_gpl = sorted(gn - sn)

def top_prefixes(names, n=30):
    c = Counter()
    for s in names:
        p = s.split("_")[0] if "_" in s else s[:12]
        c[p] += 1
    return c.most_common(n)

print("\n=== Text symbols ONLY IN STOCK (missing from GPL) ===")
for k, v in top_prefixes(only_stock, 30):
    ex = [s for s in only_stock if (s.split("_")[0] if "_" in s else s[:12]) == k][:4]
    print(f"  {k:22s} {v:4d}  {', '.join(ex)}")

print("\n=== Text symbols ONLY IN GPL (extra vs stock) ===")
for k, v in top_prefixes(only_gpl, 30):
    ex = [s for s in only_gpl if (s.split("_")[0] if "_" in s else s[:12]) == k][:4]
    print(f"  {k:22s} {v:4d}  {', '.join(ex)}")
