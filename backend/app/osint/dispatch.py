from app.models import Source
from app.osint.base import Fetcher
from app.osint.dns import DnsFetcher
from app.osint.whois import WhoisFetcher

# Source -> Fetcher mapping for enabled, key-free sources.
# Disabled or key-required sources are not registered here;
# the pipeline handles them as skipped without querying this dict.
FETCHERS: dict[Source, Fetcher] = {
    Source.dns: DnsFetcher(),
    Source.whois: WhoisFetcher(),
}
