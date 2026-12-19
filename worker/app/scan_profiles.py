"""Fixed profiles: no operator-supplied Nmap arguments or script names."""
IDENTIFICATION_SCRIPTS = "http-title,http-server-header,ssl-cert,rtsp-methods"

def profile_options(name, timing="3", ports="top-100"):
    if name == "quick":
        return {"timing": timing, "ports": ports, "scripts": None}
    if name == "detailed":
        return {"timing": "4", "ports": "top-1000", "scripts": IDENTIFICATION_SCRIPTS}
    raise ValueError("Unknown discovery profile")
