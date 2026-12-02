# Roadmap

Week 1, this branch, is the inventory, the advisory match, and a v0 CWE-to-SPARTA crosswalk. The weeks below are the rest of the first month. None of them are started.

## Week 2 — Internet-facing and command-path flags

Add two fields to the inventory: whether the component is reachable off the mission network, and whether it sits on the command path (it can cause a command to be sent, or it can drop one). The ranker uses the flags. A CVE in KEV on the command path sorts above the same class of CVE on a bench-only tool. The flags are declared by the operator in the inventory file. The tool does not discover them.

## Week 3 — Two-page ground-segment patch brief

Turn the ranked table into a two-page brief a small team can read: what to patch, the version to move to when the advisory names one, why it matters for positive control of the vehicle, the SPARTA countermeasures for the weakness class, and the SPD-5 principle that brief is speaking to. Still public data only. Still no claim that the crosswalk is Aerospace's.

## Week 4 — Demo on a frozen set of public CVEs

Record the OSV, GitHub Advisory, NVD, KEV, and EPSS responses for the sample inventory so the walkthrough runs with the network off. The live query stays available. The recording is the demo, dated, and it is not edited to add CVEs that were not in the responses.
