# Endpoint locality in Argus 5.2

Locality describes each endpoint relative to the capture source. Two sensors observing the same exchange can legitimately report different scores. With `ARGUS_GENERATE_LOCALITY=yes`, the sensor emits the following scale.

| Score | Meaning | Example for a capture source assigned 192.0.2.10/24 |
| --- | --- | --- |
| 0 | Address assigned to the source | 192.0.2.10 |
| 1 | Another address on an assigned subnet | 192.0.2.77 |
| 2 | No assignment or subnet matched for this family | 198.51.100.4 |

### From capture input to flow report

`ArgusRefreshLocalAddresses()` collects live addresses and masks, including aliases. A configured host address and prefix supplies a fallback per interface and address family. Independent interfaces have separate inventories. Bonded and duplicate-input groups use the union of their members. Replay and imported flows use explicit assignments for the input. This makes replay independent of the reader's host and means all exporters on one import input share that input's assignments. [Configuration and examples](configuration.md#endpoint-locality)

Each packet-derived report uses the interface assignments Argus knows on the first observed packet counted in that report. A renumbering later in the interval does not change its scores or split the flow. The first packet of the next interval uses the refreshed inventory. A fragment can be that first packet, even if its transport header arrives later. Fragment tracking and accounting also run with locality disabled. A NetFlow import supplies a completed observation and uses only the input's explicit assignments.

Argus scores IPv4 and IPv6 classic and layer-3 matrix endpoints, and IPv4 ARP sender and target protocol addresses. An exact address match takes precedence over any subnet match. The sensor puts the saved scores in reported endpoint order when it queues the record. A consumer that reverses a report must move scores and their presence bits with the corresponding endpoints. [Modeler](../argus/ArgusModeler.c) · [Locality implementation](../argus/ArgusLocality.c)

The sensor writes a three-word v5 DSR. For the assigned source and on-link destination above, the bytes are `6a 00 03 03 00 00 00 01 00 00 00 00`. Both endpoint qualifier bits are set. Bytes 6 and 7 are unsigned source and destination scores. Status and both organization fields are zero. Enabling locality with no assignments produces a present `2,2` for eligible endpoints. Disabling locality (the default) or using an ineligible flow omits the DSR. Readers must check presence per endpoint, including when its value is zero. [Data model](data-model.md)

### Client interpretation and migration

In clients revision `f5bfd3af`, `ArgusResolveEndpointLocality()` in `common/argus_util.c` prefers a qualified stored score, then consults the client labeler for eligible IP flows. An unresolved endpoint yields unknown. The combined field `loc` is the minimum when both endpoints resolve. Consequently, numeric display can include a value derived at read time. Inspect the original DSR and qualifiers when establishing what the sensor supplied.

The shipped client sample still calls higher values more local. Its policy accepts unsigned scores from 0 to 255 and optional group names. The symbolic formatter renders 0 as empty, 1 as `wan`, and 2 as `man`. The wire type has no scale identifier. When migrating a site, identify the policy that produced each stream and map its documented categories explicitly before comparing historic and sensor scores. Preserve original qualified values during relay and fill-only labeling. A numeric inversion of archived scores cannot recover the meaning of an undocumented site policy.

### Reproduce the interoperability check

Run from the sensor checkout with both distributions built in adjacent directories. The fixture checks the wire bytes and then checks numeric reads before and after a fill-only rewrite with correction disabled. The last two commands repeat the rewrite with default correction.

```sh
d=$(mktemp -d)
RA_BIN="$PWD/../clients/bin/ra" RALABEL_BIN="$PWD/../clients/bin/ralabel" \
  python3 security-review/regression-tests/fixtures/locality.py "$d"
../clients/bin/ralabel -F /dev/null -f "$d/ralabel.conf" -r "$d/locality.argus" -w "$d/default.argus"
../clients/bin/ra -F "$d/rarc" -n -r "$d/default.argus" -c , -s saddr,daddr,sloc,dloc
```

On macOS arm64 on 2026-12-22, the existing local binaries passed the sensor fixture and the clients' `security-review/regression-tests/test_locality_and_groups.sh`. With default correction, the rewritten IPv6 row for `2001:db8:1::99 → 2001:db8:1::10` read `0,1`; the source is on-link and the destination assigned, so the expected result is `1,0`. An IPv4 row for `192.0.2.10 → 192.0.2.77` read `1,0` instead of `0,1`. Comparing by address catches this even if a client legitimately changes report orientation. Sensor checkout was `d1f50c1`. Client binary SHA-256 prefixes were `59ecbb5529bb4d59` (ra) and `b7ad9fe6be18bdde` (ralabel). A clean client build remains to be verified. [Fixture](../security-review/regression-tests/fixtures/locality.py) · [Historical observations](../development/releases/5.2.0/client-handoff.md#endpoint-locality-client-release-action)

### Client release acceptance

| Check | Passing evidence |
| --- | --- |
| Direction and relay | Repeat the address-based assertions after default correction, explicit reversal, a ralabel rewrite, a radium round trip and racluster aggregation. Include IPv4, IPv6, ARP and distinct sensors observing the same endpoints. Document how aggregates handle differing scores. |
| Zero and missing values | Exercise zero from both a sensor and a configured client prefix, one qualified side, both absent, explicit 2,2, and a legacy score above 127. Verify fill-only and explicit overwrite separately on each side. Audit the positive-only checks and prefix inheritance in clients/common/argus_label.c, including nested prefixes and interface-derived defaults. |
| User-visible ordering | Compare numeric and symbolic sloc/dloc, combined loc, rasort ordering, filters and locality-based direction decisions on the same records. Check optional address groups independently. Update the sample, manuals and migration examples to agree with the selected client defaults. |
| Mixed streams and release artifact | Exercise a known higher-is-more-local site archive alongside sensor output. Record the configured policy, original bytes and expected interpretation for each. Repeat with installed clients on macOS and Linux and link results from the client release checklist. |
