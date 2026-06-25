from app.models import Source
from app.osint.abuseipdb import AbuseIPDBFetcher
from app.osint.base import Fetcher
from app.osint.dns import DnsFetcher
from app.osint.otx import OTXFetcher
from app.osint.urlhaus import URLHausFetcher
from app.osint.virustotal import VirusTotalFetcher
from app.osint.whois import WhoisFetcher

# Source -> Fetcher mapping. Disabled or key-unavailable sources are skipped
# by the executor; the registry + key check happens there, not here.
FETCHERS: dict[Source, Fetcher] = {
    Source.dns: DnsFetcher(),
    Source.whois: WhoisFetcher(),
    Source.abuseipdb: AbuseIPDBFetcher(),
    Source.virustotal: VirusTotalFetcher(),
    Source.otx: OTXFetcher(),
    Source.urlhaus: URLHausFetcher(),   # built; gated off in sources.yaml (enabled:false)
}
