# redirect-manager

Configures R-held launch redirects for installed titles. It scans
`/kaihen/redirects/<16 hex title id>/exefs.nsp` on the SD card and writes
`/kaihen/redirects.cfg`; HEN reads the file when a launch is armed and
swaps the title's CodeFS for the named image.

Only images of titles installed (or otherwise licensed) on the console are
supported: the launched process keeps the installed title's own signed
policy and entitlement. This tool only writes the SD card.
