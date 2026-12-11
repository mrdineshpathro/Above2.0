import warnings

# Silence third-party deprecation warnings from Scapy.
warnings.filterwarnings("ignore", message=r".*scapy\.contrib\.igmp.*is deprecated.*")
warnings.filterwarnings("ignore", message=r".*The DNS fields.*are now PacketListField.*")
warnings.filterwarnings("ignore", message=r".*httpx.*starlette.testclient.*deprecated.*")
try:
    from starlette.testclient import StarletteDeprecationWarning
    warnings.filterwarnings("ignore", category=StarletteDeprecationWarning)
except Exception:
    pass
