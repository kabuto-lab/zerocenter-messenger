# Decision log (HC01 freeze)

| ID | Status | Note |
|---|---|---|
| D01 Carrier TLS1.3+WSS+H1.1 | **ACCEPTED** | H2/uTLS out of v1 |
| D02 Library strategy | **ACCEPTED (HC02)** | `libp2p-websocket` 0.43.2; no vendored patch; evidence/HC02_SPIKE.md |
| D03 Endpoint grammar | **ACCEPTED** | path `/me55/transport/v1` proposed; typed Multiaddr |
| D04 TransportPolicy | **ACCEPTED** | Legacy + HttpsOnly; Preferred deferred |
| D05 Trust layers | **ACCEPTED** | Discovery/TLS/Noise/App independent |
| D06 Budgets/errors | **ACCEPTED** | Tables in HC_DESIGN.md |
| D07 Ingress/quotas | **ACCEPTED** | loopback WS + nginx; no second PeerId |
| D08 Manifest additive | **ACCEPTED** | `https_endpoints` on JSON v1 |
| D09 Rollout | **ACCEPTED** | standby→primary→sign→default HttpsOnly |

No user re-authorization required; package already authorized.
