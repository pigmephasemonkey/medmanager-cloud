# Known MedManager Cloud Connect servers

<!-- Generated from servers.json by `node servers/build.mjs --write`. Edit servers.json, not this file. -->

Updated 2026-12-22. The apps load this list in Cloud Connect (Load the list of servers)
from servers.json; a typed address works too. Both files are on the releases page:
<https://github.com/pigmephasemonkey/medmanager-cloud/releases/tag/server-list>

| Server | Address | Version | Run by | Notes |
| --- | --- | --- | --- | --- |
| MedManager (stealthit.ca) | <https://medmanager.stealthit.ca> | PHP (MariaDB) | MedManager project | Default. The PHP version, on shared cPanel hosting. |
| MedManager on Cloudflare | <https://medmanager-cloud.jbrowatzke.workers.dev> | Cloudflare Workers | MedManager project | The Cloudflare Workers version. |
| MedManager (hightechoilfieldsvc.com) | <https://hightechoilfieldsvc.com/mmcloud> | PHP (MariaDB) | High Tech Oilfield Services | The WordPress plugin, in the site's mmcloud folder. |

Every server sees only sealed packets: your data is encrypted on your devices with your Cloud Connect
password before it leaves them. To run your own server, or to add yours to this list, see
<https://github.com/pigmephasemonkey/medmanager-cloud>.
