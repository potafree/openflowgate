# Trademark and Interoperability Guidance

This document is a trademark policy and a set of interoperability requests. It is **not** an additional term of the GNU General Public License. It does not restrict any right the GPL grants you: you may use, study, modify, build, and redistribute the source code under `GPL-3.0-or-later` without asking permission.

## Names covered

"OpenFlowGate" and "potafree" are names used by the project maintainers. No trademark license is granted by the source license. Truthful, nominative references (for example "compatible with OpenFlowGate" or "based on OpenFlowGate") are fine.

## Please do not

- present a modified build as an official OpenFlowGate release, or imply endorsement by the maintainers;
- use the project name or logos as the name of a different product.

## Interoperability requests for derived drivers

If you distribute a modified Windows kernel driver, it can collide on a machine with an officially signed `ofg_wfp.sys` build if both use the same identifiers. To avoid that, we ask that a modified driver use its own:

- driver service name (instead of `ofg_wfp`),
- device symbolic link (instead of `\\.\OpenFlowGate`),
- WFP provider, sublayer, and callout GUIDs.

This is a request to avoid breaking users' machines, not a license condition. Official signed binaries, if and when they exist, will be published only on the project's own release pages.
