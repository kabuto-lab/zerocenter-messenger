//! Durable offline catch-up through the same application receive/receipt pipeline.
use super::mailbox_v2::{MailboxWork, PendingRpc};
use super::*;
use crate::protocol::mailbox::{
    MailboxRecord, MailboxRequest, MailboxResponse, RejectCode, RequestBody, ResponseBody,
};
use crate::storage::FetchKey;

impl P2PNode {
    pub(super) fn mailbox_capacity(&self, peer: PeerId) -> bool {
        self.inflight_mailbox.len() < 16
            && self
                .inflight_mailbox
                .values()
                .filter(|p| p.request.keeper == peer.to_bytes())
                .count()
                < 4
    }
    pub(super) fn send_mailbox_receive(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        address: Multiaddr,
        body: RequestBody,
        work: MailboxWork,
    ) -> bool {
        if !self.mailbox_capacity(peer) {
            return false;
        }
        let Ok(request) = MailboxRequest::new(
            peer.to_bytes(),
            body,
            self.identity.keypair(),
            unix_seconds_now(),
        ) else {
            return false;
        };
        swarm.add_peer_address(peer, address);
        let id = swarm
            .behaviour_mut()
            .mailbox
            .send_request(&peer, request.clone());
        self.voice.keeper_asked(peer);
        self.inflight_mailbox
            .insert(id, PendingRpc::new(request, work));
        true
    }
    pub(super) fn maintain_mailbox_receiver(&mut self, swarm: &mut Swarm<Behaviour>) {
        self.expire_mailbox_requests();
        let peers = match self.trusted_mailbox_peers() {
            Ok(p) if !p.is_empty() => p,
            _ => return,
        };
        let own = self.peer_id().to_bytes();
        let now = unix_seconds_now();
        let acks = self
            .message_store
            .as_ref()
            .map(|s| s.mailbox_due_acks(&own, now, 16));
        if let Some(Ok(acks)) = acks {
            for task in acks {
                let Some((peer, address)) = peers.iter().find(|(p, _)| p.to_bytes() == task.keeper)
                else {
                    continue;
                };
                if !self.mailbox_capacity(*peer) || self.inflight_mailbox.values().any(|p|matches!(&p.work,MailboxWork::Ack(old) if old.keeper==task.keeper && old.ack.signed_hash()==task.ack.signed_hash())) {continue;}
                if !matches!(
                    self.message_store
                        .as_ref()
                        .map(|s| s.mailbox_ack_attempt(&task, now)),
                    Some(Ok(true))
                ) {
                    continue;
                }
                self.send_mailbox_receive(
                    swarm,
                    *peer,
                    address.clone(),
                    RequestBody::Ack {
                        ack: task.ack.clone(),
                    },
                    MailboxWork::Ack(task),
                );
            }
        }
        let tasks = match self
            .message_store
            .as_ref()
            .map(|s| s.mailbox_due_fetches_of(&own, now, 16, Some(false)))
        {
            Some(Ok(tasks)) => tasks,
            Some(Err(e)) => {
                warn!("Cannot load offline receive tasks: {}", e);
                return;
            }
            None => return,
        };
        let mut local_budget = 8;
        for task in tasks {
            let Some((peer, address)) = peers.iter().find(|(p, _)| p.to_bytes() == task.key.keeper)
            else {
                continue;
            };
            if self.inflight_mailbox.values().any(|p|matches!(&p.work,MailboxWork::Fetch(old) if old.keeper==task.key.keeper && old.epoch==task.key.epoch && old.tag==task.key.tag)){continue;}
            if task.record.is_none() && !self.mailbox_capacity(*peer) {
                continue;
            }
            if task.record.is_some() && local_budget == 0 {
                continue;
            }
            if !matches!(
                self.message_store
                    .as_ref()
                    .map(|s| s.mailbox_fetch_attempt(&task.key, now)),
                Some(Ok(true))
            ) {
                continue;
            }
            if let Some(record) = task.record {
                local_budget -= 1;
                self.apply_mailbox_record(swarm, &task.key, &record);
            } else {
                self.send_mailbox_receive(
                    swarm,
                    *peer,
                    address.clone(),
                    RequestBody::Get {
                        locator: task.entry.locator(&own),
                    },
                    MailboxWork::Fetch(task.key),
                );
            }
        }
        for (peer, address) in peers {
            if !self.mailbox_capacity(peer)
                || self.mailbox_next_list.get(&peer).is_some_and(|t| *t > now)
                || self.inflight_mailbox.values().any(|p| {
                    p.request.keeper == peer.to_bytes() && matches!(p.work, MailboxWork::List)
                })
            {
                continue;
            }
            let Some(Ok(cursor)) = self
                .message_store
                .as_ref()
                .map(|s| s.mailbox_cursor(&peer.to_bytes(), &own))
            else {
                continue;
            };
            self.mailbox_next_list
                .insert(peer, now + self.mailbox_list_pause());
            self.send_mailbox_receive(
                swarm,
                peer,
                address,
                RequestBody::List {
                    recipient: own.clone(),
                    after: cursor.after,
                    upper: cursor.upper,
                    limit: 128,
                },
                MailboxWork::List,
            );
        }
    }
    pub(super) fn accept_mailbox_receive_response(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        work: MailboxWork,
        request: &MailboxRequest,
        response: MailboxResponse,
    ) {
        let now = unix_seconds_now();
        match work {
            MailboxWork::List => {
                let Some(store) = &self.message_store else {
                    return;
                };
                let result = match &response.body {
                    ResponseBody::Page { .. } => store.mailbox_commit_page(request, &response, now),
                    ResponseBody::Rejected {
                        code: RejectCode::CursorReset,
                    } => store.mailbox_reset_cursor(&peer.to_bytes(), &self.peer_id().to_bytes()),
                    _ => return,
                };
                if let Err(e) = result {
                    warn!("Cannot commit mailbox page: {}", e);
                    return;
                }
                if let Ok(cursor) =
                    store.mailbox_cursor(&peer.to_bytes(), &self.peer_id().to_bytes())
                {
                    let requested_after = match request.body {
                        RequestBody::List { after, .. } => after,
                        _ => 0,
                    };
                    if cursor.upper.is_some() || (cursor.after == 0 && requested_after > 0) {
                        self.mailbox_next_list.insert(peer, now);
                    }
                }
            }
            MailboxWork::Fetch(key) | MailboxWork::VoiceFetch(key) => {
                if let ResponseBody::Record { record } = response.body {
                    if matches!(
                        self.message_store.as_ref().map(|s| s.mailbox_save_fetched(
                            &key,
                            record.clone(),
                            now
                        )),
                        Some(Ok(()))
                    ) {
                        self.apply_mailbox_record(swarm, &key, &record);
                    }
                }
            }
            MailboxWork::Ack(task) => {
                if matches!(response.body, ResponseBody::AckStored { .. }) {
                    if let Some(store) = &self.message_store {
                        let _ = store.mailbox_ack_stored(&task);
                    }
                }
            }
            MailboxWork::Sender(_) | MailboxWork::Voice(_) | MailboxWork::VoiceRoom(_) => {}
        }
    }
    pub(super) fn apply_mailbox_record(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        key: &FetchKey,
        record: &MailboxRecord,
    ) {
        let now = unix_seconds_now();
        let verified = (|| -> Result<PeerId> {
            record.validate(now, None)?;
            anyhow::ensure!(
                record.recipient == self.peer_id().to_bytes(),
                "wrong offline recipient"
            );
            let (message, payload) = self.open_incoming(&record.wire)?;
            let sender = self.verify_envelope_sender(&message)?;
            // An alias says nothing about the author, whom the seal names.
            let alias = self.accepts_metadata()
                && message.is_sealed()
                && !crate::protocol::voice::is_voice_wire(&record.wire);
            anyhow::ensure!(
                alias || sender.to_bytes() == record.sender,
                "offline publisher differs from actual sender"
            );
            self.check_payload_metadata(&message, &payload)?;
            Ok(sender)
        })();
        let sender = match verified {
            Ok(sender) => sender,
            Err(_) => {
                if let Some(store) = &self.message_store {
                    let _ = store.mailbox_fetch_error(key, "offline_invalid_envelope", true);
                }
                return;
            }
        };
        let outcome = self.process_incoming_dm(swarm, sender, &record.wire);
        let Some(store) = &self.message_store else {
            return;
        };
        match outcome {
            DirectMessageResponse::Applied => {
                if let Err(e) = store.mailbox_ack_committed_fetch_by(
                    key,
                    Some(&sender.to_bytes()),
                    self.identity.keypair(),
                    unix_seconds_now(),
                ) {
                    warn!("Cannot persist offline commit ACK: {}", e);
                }
            }
            DirectMessageResponse::Deferred { .. } => {
                let _ = store.mailbox_fetch_error(key, "waiting_group_state", false);
            }
            DirectMessageResponse::Rejected {
                reason:
                    crate::network::RejectionReason::InvalidContent
                    | crate::network::RejectionReason::NotAuthorized
                    | crate::network::RejectionReason::SessionReplaced
                    | crate::network::RejectionReason::ExpiredPrekey
                    | crate::network::RejectionReason::UnknownPrekeyGeneration,
            } if self.voice_enabled() && crate::protocol::voice::is_voice_wire(&record.wire) => {
                // The same bytes get the same answer for the rest of the week.
                let _ = store.mailbox_fetch_error(key, "receiver_refused", true);
            }
            DirectMessageResponse::Rejected { .. } => {
                let _ = store.mailbox_fetch_error(key, "receiver_not_applied", false);
            }
        }
    }
}
