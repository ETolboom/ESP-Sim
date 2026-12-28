//! EC-JPAKE pairing and quick-reconnect authentication handlers.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use espsim_crypto::{
    hmac_sha256, EcJpake, EcJpakeRole, JPAKE_CLIENT_R2_LEN, JPAKE_R1_LEN, JPAKE_SERVER_R2_LEN,
};

use crate::msgs::{Jpake3SessionKeyResponse, TdMsg};
use crate::state::{td_session_key, TandemIo, TandemPump, TdJpakeStep, TdRequest};

const JPAKE_HALF: usize = 165;
const KC_NONCE: usize = 2;
const KC_DIGEST: usize = 18;

fn same_ct(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl TandemPump {
    pub fn pairing_reset(&mut self) {
        self.jpake = None;
        self.jpake_step = TdJpakeStep::Idle;
        self.jpake_quick = false;
        self.jpake_round2_failed = false;
        self.jpake_secret.fill(0);
    }

    fn pairing_failed(&mut self, io: &mut dyn TandemIo, why: &str) {
        self.pairing_reset();
        self.drop_link(io, why);
    }

    fn reply_round(
        &mut self,
        io: &mut dyn TandemIo,
        rq: &TdRequest<'_>,
        response: TdMsg,
        round: &[u8],
    ) {
        let mut cargo = [0u8; 2 + JPAKE_SERVER_R2_LEN];
        cargo[2..2 + round.len()].copy_from_slice(round);
        self.reply(io, rq, response, &cargo[..2 + round.len()]);
    }

    pub fn dispatch_pairing(&mut self, io: &mut dyn TandemIo, rq: &TdRequest<'_>) -> bool {
        match rq.id {
            TdMsg::CentralChallengeRequest | TdMsg::PumpChallengeRequest => {
                self.log_fmt(
                    io,
                    format_args!(
                        "{}: this pump pairs by its six digits only",
                        rq.id.info().name
                    ),
                );
                true
            }
            TdMsg::Jpake1aRequest => {
                self.jpake_1a(io, rq);
                true
            }
            TdMsg::Jpake1bRequest => {
                self.jpake_1b(io, rq);
                true
            }
            TdMsg::Jpake2Request => {
                self.jpake_2(io, rq);
                true
            }
            TdMsg::Jpake3SessionKeyRequest => {
                self.jpake_3(io, rq);
                true
            }
            TdMsg::Jpake4KeyConfirmationRequest => {
                self.jpake_4(io, rq);
                true
            }
            _ => false,
        }
    }

    fn jpake_1a(&mut self, io: &mut dyn TandemIo, rq: &TdRequest<'_>) {
        if rq.cargo.len() != 2 + JPAKE_HALF || self.jpake_step != TdJpakeStep::Idle {
            self.pairing_failed(io, "Jpake1aRequest out of turn");
            return;
        }
        let code = self.st.pairing_code_str().as_bytes();
        let Ok(mut j) = EcJpake::new(EcJpakeRole::Server, code) else {
            self.pairing_failed(io, "could not make round 1");
            return;
        };
        let mut server1 = [0u8; JPAKE_R1_LEN];
        let mut rng = |out: &mut [u8]| io.random(out);
        if j.write_round1(&mut rng, &mut server1).is_err() {
            self.pairing_failed(io, "could not make round 1");
            return;
        }
        self.jpake = Some(j);
        self.jpake_server1 = server1;
        self.jpake_client1[..JPAKE_HALF].copy_from_slice(&rq.cargo[2..]);
        self.jpake_step = TdJpakeStep::Await1b;
        self.reply_round(io, rq, TdMsg::Jpake1aResponse, &server1[..JPAKE_HALF]);
    }

    fn jpake_1b(&mut self, io: &mut dyn TandemIo, rq: &TdRequest<'_>) {
        if rq.cargo.len() != 2 + JPAKE_HALF || self.jpake_step != TdJpakeStep::Await1b {
            self.pairing_failed(io, "Jpake1bRequest out of turn");
            return;
        }
        self.jpake_client1[JPAKE_HALF..].copy_from_slice(&rq.cargo[2..]);
        let ok = self
            .jpake
            .as_mut()
            .is_some_and(|j| j.read_round1(&self.jpake_client1).is_ok());
        if !ok {
            self.pairing_failed(io, "the phone's round 1 did not verify");
            return;
        }
        self.jpake_step = TdJpakeStep::Await2;
        let second = self.jpake_server1;
        self.reply_round(io, rq, TdMsg::Jpake1bResponse, &second[JPAKE_HALF..]);
    }

    fn jpake_2(&mut self, io: &mut dyn TandemIo, rq: &TdRequest<'_>) {
        if self.jpake_step != TdJpakeStep::Await2 {
            self.pairing_failed(io, "Jpake2Request out of turn");
            return;
        }
        let round2 = if rq.cargo.len() == 2 + JPAKE_CLIENT_R2_LEN {
            Some(&rq.cargo[2..])
        } else {
            None
        };
        let mut mine = [0u8; JPAKE_SERVER_R2_LEN];
        let mut len = 0usize;
        let wrote = if let Some(j) = self.jpake.as_ref() {
            let mut rng = |out: &mut [u8]| io.random(out);
            match j.write_round2(&mut rng, &mut mine) {
                Ok(n) => {
                    len = n;
                    true
                }
                Err(_) => false,
            }
        } else {
            false
        };
        if !wrote {
            self.pairing_failed(io, "could not make round 2");
            return;
        }
        // A round 2 that does not verify is answered all the same and fails at round 3.
        let mut ok = false;
        if let (Some(r2), Some(j)) = (round2, self.jpake.as_mut()) {
            if j.read_round2(r2).is_ok() {
                if let Ok(secret) = j.derive_secret() {
                    self.jpake_secret = secret;
                    ok = true;
                }
            }
        }
        self.jpake_round2_failed = !ok;
        self.jpake_step = TdJpakeStep::Await3;
        self.reply_round(io, rq, TdMsg::Jpake2Response, &mine[..len]);
    }

    fn jpake_3(&mut self, io: &mut dyn TandemIo, rq: &TdRequest<'_>) {
        if self.jpake_step == TdJpakeStep::Idle {
            if !self.st.paired {
                self.pairing_failed(
                    io,
                    "the phone reconnected with a pairing the pump does not have",
                );
                return;
            }
            self.jpake_secret = self.st.long_term_key;
            self.jpake_quick = true;
        } else if self.jpake_step != TdJpakeStep::Await3 || self.jpake_round2_failed {
            let why = if self.jpake_round2_failed {
                "the phone's round 2 did not verify (a wrong pairing code?)"
            } else {
                "Jpake3SessionKeyRequest out of turn"
            };
            self.pairing_failed(io, why);
            return;
        }
        io.random(&mut self.jpake_nonce3);
        self.jpake_step = TdJpakeStep::Await4;
        let m = Jpake3SessionKeyResponse {
            app_instance_id: 0,
            device_key_nonce: self.jpake_nonce3,
            device_key_reserved: [0u8; 8],
        };
        let mut cargo = [0u8; Jpake3SessionKeyResponse::SIZE];
        let n = m.encode(&mut cargo);
        self.reply(io, rq, TdMsg::Jpake3SessionKeyResponse, &cargo[..n]);
    }

    fn jpake_4(&mut self, io: &mut dyn TandemIo, rq: &TdRequest<'_>) {
        if self.jpake_step != TdJpakeStep::Await4
            || rq.cargo.len() != usize::from(TdMsg::Jpake4KeyConfirmationRequest.info().size)
        {
            self.pairing_failed(io, "Jpake4KeyConfirmationRequest out of turn");
            return;
        }
        let key = td_session_key(&self.jpake_nonce3, &self.jpake_secret);
        let digest = hmac_sha256(&key, &rq.cargo[KC_NONCE..KC_NONCE + 8]);
        if !same_ct(&digest, &rq.cargo[KC_DIGEST..KC_DIGEST + 32]) {
            let why = if self.jpake_quick {
                "the phone's key confirmation did not verify: its pairing is not this pump's"
            } else {
                "the phone's key confirmation did not verify (a wrong pairing code?)"
            };
            self.pairing_failed(io, why);
            return;
        }
        let mut cargo = [0u8; 50];
        let resp_size = usize::from(TdMsg::Jpake4KeyConfirmationResponse.info().size);
        io.random(&mut cargo[KC_NONCE..KC_NONCE + 8]);
        let resp_digest = hmac_sha256(&key, &cargo[KC_NONCE..KC_NONCE + 8]);
        cargo[KC_DIGEST..KC_DIGEST + 32].copy_from_slice(&resp_digest);
        self.reply(
            io,
            rq,
            TdMsg::Jpake4KeyConfirmationResponse,
            &cargo[..resp_size],
        );

        if !self.jpake_quick {
            self.st.long_term_key = self.jpake_secret;
            self.st.paired = true;
            self.dirty = true;
        }
        let quick = self.jpake_quick;
        self.log_msg(
            io,
            if quick {
                "paired again, from the kept secret"
            } else {
                "paired"
            },
        );
        self.pairing_reset();
        self.set_authenticated(&key);
    }
}
