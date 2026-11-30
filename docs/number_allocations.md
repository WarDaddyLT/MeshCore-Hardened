# Number Allocations

This page records the allocation table imported with the [source baseline](hardened/source-baseline.md). It applies to the 16-bit application type inside a stock group datagram. The [authenticated Public pilot](hardened/authenticated-public-wire-format.md) uses group text and adds no group datagram allocation.

## Group Data Types

The `PAYLOAD_TYPE_GRP_DATA` payloads have a 16-bit data-type field, which identifies which application the packet is for.

Coordinate new shared allocations with the upstream MeshCore project. A Hardened-only documentation change cannot reserve an identifier in the upstream registry.

NOTE: the range FF00 - FFFF is for use while you're developing, doing POC, and for these you don't need to request to use/allocate.

Once you have a working app/project, you need to be able to demonstrate it exists/works, and THEN request type IDs. So, just use the testing/dev range while developing, then request IDs before you transition to publishing your project.

| Data-Type range | App name                    | Contact                                                           |
|-----------------|-----------------------------|-------------------------------------------------------------------|
| 0000 - 00FF     | -reserved for internal use- |                                                                   |
| 0100            | MeshCore Open               | zsylvester@monitormx.com — https://github.com/zjs81/meshcore-open |
| 0110 - 011F     | Ripple                      | ripple_biz@protonmail.com — https://buymeacoffee.com/ripplebiz    |
| 0120            | MCO Advanced                | most.original.address@gmail.com — https://hdden.ru/MCOa/          |
| 0130 - 013F     | StreamSensor                | william@housedillon.com - https://housedillon.com/blog/lora-e5-with-seeed-fusion |
| 0140            | Nelos                       | support@nelos.app — https://nelos.app                             |
| FF00 - FFFF     | -reserved for testing/dev-  |                                                                   |

(add rows, inside the range 0100 - FEFF for custom apps)
