import csv, random
CATALOG = {  # nom: (vendor CPE, product CPE, versions)
 "nginx": ("f5","nginx",["1.18.0","1.20.2","1.22.1","1.24.0"]),
 "httpd": ("apache","http_server",["2.4.41","2.4.49","2.4.52","2.4.57"]),
 "openssl": ("openssl","openssl",["1.1.1k","1.1.1n","3.0.2","3.0.7"]),
 "openssh": ("openbsd","openssh",["7.4","8.2","8.9","9.3"]),
 "php": ("php","php",["7.4.3","8.0.10","8.1.12"]),
 "tomcat": ("apache","tomcat",["9.0.30","9.0.54","10.0.20"]),
 "log4j": ("apache","log4j",["2.14.1","2.17.1"]),
 "postgresql": ("postgresql","postgresql",["12.5","13.4","14.5","15.2"]),
 "mysql": ("oracle","mysql",["5.7.30","8.0.23","8.0.32"]),
 "redis": ("redis","redis",["5.0.7","6.0.9","6.2.6","7.0.5"]),
 "jenkins": ("jenkins","jenkins",["2.319","2.346","2.401"]),
 "grafana": ("grafana","grafana",["8.3.0","9.1.0","9.5.0"]),
 "wordpress": ("wordpress","wordpress",["5.8","6.0","6.2"]),
 "confluence": ("atlassian","confluence_server",["7.13.0","7.18.0"]),
}
ROLES = {  # rôle: (pile, criticité de base, peut être public)
 "web": (["nginx","openssl","openssh","php"],4,True),
 "app": (["tomcat","log4j","openssl","openssh"],4,False),
 "db": (["postgresql","mysql","openssh"],5,False),
 "cache": (["redis","openssh"],3,False),
 "ci": (["jenkins","openssh","openssl"],3,False),
 "mon": (["grafana","nginx","openssh"],2,False),
 "cms": (["wordpress","php","httpd","mysql","openssh"],3,True),
 "wiki": (["confluence","postgresql","openssh"],2,True),
}
FIELDS = ["asset_id","hostname","role","environment","exposure","criticality","vendor","product","version"]

def generate(seed=42, n=60):
    rng, roles, rows = random.Random(seed), list(ROLES), []
    for i in range(1, n + 1):
        role = roles[(i-1) % len(roles)]
        stack, base, public = ROLES[role]
        env = rng.choices(["prod","staging","dev"], [.6,.2,.2])[0]
        expo = "internet" if public and env == "prod" and rng.random() < .8 else "internal"
        crit = min(5, max(1, base + rng.choice([-1,0,0,1])))
        if env == "dev": crit = max(1, crit-1)
        for s in stack:
            v, p, vers = CATALOG[s]
            rows.append(dict(asset_id=f"A{i:03d}", hostname=f"{role}-{env}-{i:03d}", role=role,
                             environment=env, exposure=expo, criticality=crit,
                             vendor=v, product=p, version=rng.choice(vers)))
    return rows

def write_csv(path="data/inventory/inventory.csv"):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS); w.writeheader(); w.writerows(generate())

def read_inventory(path="data/inventory/inventory.csv"):
    rows = list(csv.DictReader(open(path, encoding="utf-8")))
    for r in rows: r["criticality"] = int(r["criticality"])
    return rows

if __name__ == "__main__":
    write_csv(); print(len(read_inventory()), "lignes")


# 202lignes