# MeshCore Hardened Alpha

[FAQ](../faq.md) · [Field instructions](how-to.md) · [Add a client](how-to.md#add-a-client) · [Set up a handheld](how-to.md#set-up-my-client)

Start with [setup by mode](mode-setup.md). Select a matching profile across the route, synchronize UTC and provide at least one relay for signed channel text. Review the [Alpha limitations](alpha-backlog.md) before deployment.

## Install and operate

| Guide | What to check |
| --- | --- |
| [Firmware catalog](firmware-catalog.md) | Exact board, variant, role and interface |
| [Mode setup](mode-setup.md) | Normal, Protected and Secure on repeaters, companions and room relays |
| [OLED controls](mode-setup.md#wio-oled-controls) | Local toggle, signed status, forwarding evidence and recovery screens |
| [Operator guide](operator-guide.md) | Setup, administrative access, grants and recovery |
| [Repeater CLI](hardened-repeater-cli.md) | Policy, local approvals, denies and diagnostics |
| [Filters and enforced settings](repeater_filter_cli.md) | SaveMeshcore defaults and limits |
| [Existing F1 deployments](authenticated-flood.md) | Shared-roster compatibility and rollback |

## Protocol and evidence

- [Trust model](project-goals.md) and [differences from stock](meshcore-differences.md)
- [Encoding, replay protection and payload budgets](hop-lab.md)
- [Five-board results, clock comparison and build coverage](five-device-test-report.md)
- [Alpha 1 repeater image checks and standalone USB policy tests](alpha-1-evidence.md)
- [Optional isolated RF validation](physical-test-matrix.md)
- [Release process](../release/README.md) and [source provenance](source-baseline.md)
