# Welcome to the Argus Project

[![Argus](logo/argus_logo_medium-6aac34a9.png)](https://openargus.org/)

**Argus is the first data network audit system.** Carter Bullard began
developing Argus at Georgia Tech in 1983. From the Georgia Tech campus,
its use spread to the backbone of the National Science Foundation Network
(NSFNET). There, Argus measured traffic and performance on a critical part
of the early Internet using packet taps on the backbone's core routers.

In 1988, Argus recorded network activity during the spread of the Morris
worm. When Carter joined the Computer Emergency Response Team (CERT) at
Carnegie Mellon University's Software Engineering Institute, he and his
colleagues [adapted Argus for incident response and network forensics](https://openargus.org/argus-ids).

In 1992, Cyndi Mills described how to account for traffic by flow in her
[Internet Accounting presentation](https://www.ietf.org/proceedings/25.pdf#page=594)
to the Internet Engineering Task Force (IETF). Two years later, at IETF 31
in San Jose, Chas DiFatta [presented Argus 1.3](https://www.ietf.org/proceedings/31/area.and.wg.reports/mgt/rmonmib/rmonmib-minutes-94dec.txt)
to the Remote LAN Monitoring working group. As the group considered
features for RMON 2, he showed how Argus tracked individual TCP connections
and recorded their history. By then, the Software Engineering Institute
was making Argus freely available.

## Auditing network activity

Argus stands for *Audit Record Generation and Utilization System*. Its
design draws on the telephone industry's call detail records. A telephone
company could account for a call by recording who called whom, when the
call began, and how long it lasted. Argus extends that idea to data
networks.

This repository contains the **Argus sensor** (`argus`). It passively
observes packets on network interfaces, reads saved packet captures, and
processes data from NetFlow and sFlow exporters.

The sensor groups related packets into **flows**, from a brief ARP exchange
on a local network to a TCP connection that lasts for days. By default,
Argus tracks both sides of a conversation together, recording the timing,
protocol state, and number of packets and bytes in each direction.

For long-lived flows, Argus reports activity at regular intervals. In
Argus 5.2.0, each report can also carry the time the sensor first saw the
flow. A single record can tell you both how long the sensor has tracked
a connection and how much data moved during the latest interval.

The sensor writes these records to files or streams them to the
[Argus clients](https://github.com/openargus/clients). The clients include
`ra` for reading and filtering records, `racluster` for aggregating flows,
and `radium` for distributing live records. Together, the sensor and
clients support network operations, performance measurement, security
monitoring, and [research](https://openargus.org/publications).

## Documentation

- [Getting started](docs/getting-started.md) and [installation](INSTALL)
  cover building the sensor and running your first capture.
- [Argus 5.2.0 release notes](RELEASE_NOTES.md) describe new measurements,
  configuration changes, and client compatibility.
- [Configuration guide](docs/configuration.md) and
  [sample configuration](support/Config/argus.conf) cover capture sources,
  flow definitions, reporting intervals, and outputs.
- [argus(8)](man/man8/argus.8) and [argus.conf(5)](man/man5/argus.conf.5)
  document command-line options and configuration settings.
- [Troubleshooting](docs/troubleshooting.md) covers common build, capture,
  and output problems.
- [Sensor architecture](docs/architecture.md) follows packets from capture
  through flow classification to record delivery.
- [Data model](docs/data-model.md) describes the v5 record format.
  [Endpoint locality](docs/locality.md) explains how the sensor relates
  addresses to the capture interface.

The [Argus authors](AUTHORS) at QoSient, LLC maintain the open source
project under the [GNU General Public License, version 3 or later](COPYING).
Other licensing options are available from QoSient.

## Join the Argus community

Since the early days at Georgia Tech, [contributors](CREDITS) have brought
ideas to Argus from the networks they operate and the research they do.
We'd love to hear what you're measuring with Argus and what you'd like to
measure next.

Share your experience or ask a question on
[argus-info](mailto:argus-info@lists.andrew.cmu.edu). For design ideas
and development discussions, write to
[argus-dev](mailto:argus-dev@lists.andrew.cmu.edu).

You can [report a bug or suggest a feature](https://github.com/openargus/argus/issues).
The `argusbug` script can help you prepare a bug report. Please
[report suspected vulnerabilities privately](SECURITY.md).

We welcome contributions of all sizes, from a clearer example in the
documentation to a test for a protocol you use or a port to a new
platform. Read the [contributing guide](CONTRIBUTING.md) and send us a
pull request.
