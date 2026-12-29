"""Isolated Linux entry point for the verified, root-owned host runtime."""

import sys
from pathlib import Path

if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("Use the supplied Linux service or python3 -I -B -S.")
app = Path(__file__).resolve().parent
if (app / "python.version").read_text().strip() != sys.implementation.cache_tag:
    raise SystemExit("Python version changed. Rebuild the verified runtime first.")
sys.path.extend([str(app), str(app / "packages")])

if sys.argv[1:] == ["check-runtime"]:
    import httpx
    import joserfc
    import openai
    from cryptography.hazmat.primitives.asymmetric import ec

    from creator_access.device import Device
    from creator_access.standby import options

    assert httpx.Client and joserfc and openai.OpenAI and options
    demo = Device(ec.generate_private_key(ec.SECP256R1()), "instagram", "creator")
    if len(demo.presence("link_only")["signature"]) != 128:
        raise SystemExit("Host signature unavailable.")
    print("Runtime ready. No credentials used or network contacted.")
else:
    from creator_access.standby import main

    raise SystemExit(main())
