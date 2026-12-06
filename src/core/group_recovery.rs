//! Bounded dependency drain and authenticated, persisted recovery requests.
use super::*;
use crate::protocol::group_recovery::{RecoveryFailure, RecoveryRequest, RecoveryStatus};

impl P2PNode {
    pub(super) fn maintain_group_recovery(&mut self, swarm: &mut Swarm<Behaviour>) {
        let Some(store) = &self.message_store else {
            return;
        };
        if let Err(e) = store.prune_group_dependencies() {
            warn!("Cannot prune group dependency state: {}", e);
            return;
        }
        let mut events = vec![];
        // A pass may unlock a later row or a previous row. Bound work on the
        // event loop; the next timer resumes a longer chain after restart too.
        for _ in 0..4 {
            let rows = match store.buffered_groups() {
                Ok(rows) => rows,
                Err(e) => {
                    warn!("Cannot read group dependencies: {}", e);
                    break;
                }
            };
            let mut progress = false;
            for row in rows {
                match store.group_dependency(&row.input()) {
                    Ok(Some(dep)) => {
                        if let Err(e) = store.ensure_recovery_request(dep, self.identity.keypair())
                        {
                            debug!("Recovery request deferred: {}", e);
                        }
                    }
                    Ok(None) => match store
                        .commit_received_group(row.input(), self.identity.keypair())
                    {
                        Ok(outcome) if !outcome.deferred => {
                            progress = true;
                            if let Some(group) = outcome.message_group {
                                events.push((group, row.sender.clone()));
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            // Database failure is retryable; authenticated bad
                            // content is terminal and never resets a DR session.
                            if e.downcast_ref::<rusqlite::Error>().is_none() {
                                let _ = store.terminal_dependency(&row.input(), "invalid_content");
                            }
                        }
                    },
                    Err(e) => {
                        if e.downcast_ref::<rusqlite::Error>().is_none() {
                            let _ = store.terminal_dependency(&row.input(), "membership_changed");
                        }
                    }
                }
            }
            if !progress {
                break;
            }
        }
        let due = match store.due_recovery_requests() {
            Ok(due) => due,
            Err(e) => {
                warn!("Cannot schedule group recovery: {}", e);
                vec![]
            }
        };
        for (group, sender) in events {
            if let Ok(sender) = PeerId::from_bytes(&sender) {
                self.emit_gui(GuiEvent::GroupMessageReceived {
                    group_id: hex::encode(group),
                    sender: sender.to_base58(),
                });
            }
        }
        for request in due {
            if self.inflight_group_recovery.len() >= 16 {
                break;
            }
            if self
                .inflight_group_recovery
                .values()
                .any(|r| r.nonce == request.nonce)
            {
                continue;
            }
            let Ok(peer) = PeerId::from_bytes(&request.responder) else {
                continue;
            };
            let id = swarm
                .behaviour_mut()
                .group_recovery
                .send_request(&peer, request.clone());
            self.inflight_group_recovery.insert(id, request);
            if !swarm.is_connected(&peer) {
                self.dial_via_relay(swarm, peer);
            }
        }
    }

    pub(super) fn handle_group_recovery_event(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        event: request_response::Event<RecoveryRequest, RecoveryStatus>,
    ) {
        match event {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request {
                    request, channel, ..
                } => {
                    let status = self
                        .message_store
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("missing store"))
                        .and_then(|store| {
                            store.answer_group_recovery(
                                &request,
                                &peer.to_bytes(),
                                &self.peer_id().to_bytes(),
                                self.identity.keypair(),
                            )
                        })
                        .unwrap_or(RecoveryStatus::Unavailable {
                            nonce: request.nonce,
                            reason: RecoveryFailure::Busy,
                            available_index: None,
                        });
                    let _ = swarm
                        .behaviour_mut()
                        .group_recovery
                        .send_response(channel, status);
                    self.kick_group_deliveries(swarm);
                }
                request_response::Message::Response {
                    request_id,
                    response,
                } => {
                    if let Some(request) = self.inflight_group_recovery.remove(&request_id) {
                        if request.responder == peer.to_bytes() {
                            if let Some(store) = &self.message_store {
                                if let Err(e) = store.accept_recovery_status(
                                    &request,
                                    &response,
                                    self.identity.keypair(),
                                ) {
                                    warn!("Rejected group recovery status: {}", e);
                                }
                            }
                        }
                    }
                }
            },
            request_response::Event::OutboundFailure { request_id, .. } => {
                self.inflight_group_recovery.remove(&request_id);
            }
            _ => {}
        }
    }
}
