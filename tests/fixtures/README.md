# Test fixtures

`whois/*.txt` are raw WHOIS replies, as python-whois's client receives them.
All except `com_held.txt` were captured live on 2026-11-16 from whois.verisign-grs.com,
whois.tld.ee and whois.eurid.eu.

`ee_held.txt` is the reply for sn.ee, captured live on 2026-12-05 from whois.tld.ee: an
expired Domain with two Statuses (expired, serverHold).

`com_held.txt` is `com_registered.txt` edited by hand to carry clientHold and redemptionPeriod.
