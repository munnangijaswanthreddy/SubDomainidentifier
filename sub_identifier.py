#!/usr/bin/env python3

LOGO = r"""
   _____       _       _____    _            _   _   _            
  / ____|     | |     |_   _|  | |          | | (_)/ _|         
 | (___  _   _| |__     | |  __| | ___ _ __ | |_ _| |_ ___ _ __ 
  \___ \| | | | '_ \    | | / _` |/ _ \ '_ \| __| |  _/ _ \  __|
  ____) | |_| | |_) |  _| || (_| |  __/ | | | |_| | ||  __/ |   
 |_____/ \__,_|_.__/  |_____\__,_|\___|_| |_|\__|_|_| \___|_|


         Sub Identifer v1.0
         
      Subdomain Enumeration Tool
"""
print("\033[92m" + LOGO + "\033[0m")

import sys
import re
import requests
import dns.resolver
from urllib.parse import urlparse, unquote

def crtsh(domain, t=60):
    try:
        r = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=t)
        r.raise_for_status()
        js = r.json()
    except Exception:
        return set()
    s = set()
    for e in js:
        for n in e.get("name_value","").splitlines():
            n = n.strip()
            if n.startswith("*."): n = n[2:]
            if n and n.endswith(domain): s.add(n.lower())
    return s

def extract(html, domain):
    hosts = set()
    for href in re.findall(r'href="([^"]+)"', html):
        if href.startswith("/l/?") and "uddg=" in href:
            m = re.search(r"uddg=([^&]+)", href)
            url = unquote(m.group(1)) if m else href
        else:
            url = href
        try:
            h = urlparse(url).hostname
            if h and h.endswith(domain) and h != domain: hosts.add(h.lower().strip("."))
        except Exception:
            pass
    for t in re.findall(r"([a-z0-9\-_.]+?\." + re.escape(domain) + r")", html, flags=re.I):
        t = t.lower().strip(".,;\"'()[]{}<>")
        if t.endswith(domain) and t != domain: hosts.add(t.strip("."))
    return hosts

def dork(domain, pages=2, timeout=15):
    q = f"site:*.{domain} -www.{domain}"
    hdr = {"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"}
    found = set()
    # DuckDuckGo POST
    for p in range(pages):
        try:
            r = requests.post("https://html.duckduckgo.com/html/", data={"q":q,"s":str(p*50)}, headers=hdr, timeout=timeout)
            if r.status_code!=200: break
            found |= extract(r.text, domain)
        except Exception:
            break
    if found: return found
    # DuckDuckGo GET
    for p in range(pages):
        try:
            r = requests.get("https://duckduckgo.com/html", params={"q":q,"s":str(p*50)}, headers=hdr, timeout=timeout)
            if r.status_code!=200: break
            found |= extract(r.text, domain)
        except Exception:
            break
    if found: return found
    # Bing fallback
    for p in range(pages):
        try:
            r = requests.get("https://www.bing.com/search", params={"q":q,"first":str(p*10+1)}, headers=hdr, timeout=timeout)
            if r.status_code!=200: break
            found |= extract(r.text, domain)
        except Exception:
            break
    return found

def resolve(subs, timeout=5):
    r = dns.resolver.Resolver()
    r.lifetime = r.timeout = timeout
    live = {}
    for s in sorted(subs):
        try:
            answers = r.resolve(s, "A")
            live[s] = [a.to_text() for a in answers]
        except Exception:
            pass
    return live

def main():
    domain = input("Enter domain (e.g. example.com): ").strip().lower()
    if not domain:
        print("\033[91m[!] No domain provided. Exiting.\033[0m"); sys.exit(1)
    crt_subs = crtsh(domain)
    dork_subs = dork(domain, pages=2)
    all_subs = crt_subs | dork_subs
    if not all_subs:
        print("\n\033[93m[!] No subdomains found.\033[0m"); return
    print(f"\n[+] Total unique candidate subdomains: {len(all_subs)}")
    print("\n[+] Resolving A records for discovered subdomains ...")
    live = resolve(all_subs)
    if live:
        print("\nLive Subdomains:\n")
        for s, ips in live.items(): print(s, "->", ", ".join(ips))
    else:
        print("\n\033[93m[!] No live subdomains resolved.\033[0m")

if __name__ == "__main__":
    main()