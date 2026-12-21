# OpenFlowGate Trademark & Official Driver Identity Policy (GPLv3 Section 7)

Pursuant to Section 7(c) and 7(e) of the GNU General Public License v3.0:

1. Neither the `GPL-3.0-or-later` license nor this repository grants any rights to use the trademarks, trade names, service marks, or logos of **potafree LLC**, **OpenFlowGate**, or **Laclune**.
2. Modified versions of the Windows kernel driver (`ofg_wfp.sys`) distributed by third parties MUST change the driver service name (do not reuse `ofg_wfp`), device symbolic link (`\\.\OpenFlowGate`), and WFP Provider/Sublayer GUIDs in order to prevent service-name collision with official signed builds installed on end-user machines.
3. Official EV/WHCP-signed driver binaries are distributed exclusively through official `potafree LLC` channels and authorized commercial licensees.
