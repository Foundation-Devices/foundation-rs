// SPDX-FileCopyrightText: © 2024 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

mod job;
mod notification;
mod redact;
mod request;
mod response;

use crate::limits::check_nesting;
use crate::{Error, Result};
pub use job::Job;
use job::JobCreator;
use notification::Notification;
pub use notification::Work;
use redact::Sensitivity;
use request::ReqKind;
pub use request::{Extensions, Info, Share, VersionRolling};
use response::Subscription;

#[cfg(feature = "alloc")]
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use embedded_io_async::{Read, ReadReady, Write};
#[cfg(not(feature = "alloc"))]
use heapless::{index_map::FnvIndexMap, String, Vec};

#[cfg(all(
    feature = "suggest-difficulty-notification",
    feature = "suggest-difficulty-request"
))]
compile_error!("You have to choose if mining.suggest_difficulty is sent as a notification or as a request. Can't be both!");

#[derive(Debug)]
// #[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Client<C: Read + ReadReady + Write, const RX_BUF_SIZE: usize, const TX_BUF_SIZE: usize> {
    network_conn: C,
    rx_buf: [u8; RX_BUF_SIZE],
    rx_free_pos: usize,
    tx_buf: [u8; TX_BUF_SIZE],
    #[cfg(feature = "alloc")]
    reqs: BTreeMap<u64, ReqKind>,
    #[cfg(not(feature = "alloc"))]
    reqs: FnvIndexMap<u64, ReqKind, 16>,
    job_creator: JobCreator,
    configuration: Option<Extensions>,
    #[cfg(feature = "alloc")]
    subscriptions: Vec<Subscription>,
    #[cfg(not(feature = "alloc"))]
    subscriptions: heapless::Vec<Subscription, 2>,
    shares_accepted: u64,
    shares_rejected: u64,
    req_id: u64,
    connected: bool,
    authorized: bool,
    /// Set after an over-long frame was dropped: bytes are discarded up to the
    /// next terminator so parsing resumes on a frame boundary.
    rx_resync: bool,
    #[cfg(feature = "alloc")]
    user: String,
    #[cfg(not(feature = "alloc"))]
    user: String<64>,
    /// The `mining.suggest_difficulty` request still waiting for its answer.
    ///
    /// Kept apart from `reqs` and replaced by the next suggestion, because many
    /// pools never answer it: an entry in `reqs` would hold its slot for the
    /// rest of the session.
    #[cfg(feature = "suggest-difficulty-request")]
    suggestion: Option<PendingSuggestion>,
}

#[cfg(feature = "suggest-difficulty-request")]
#[derive(Debug, Clone, Copy)]
struct PendingSuggestion {
    id: u64,
    difficulty: u32,
}

#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Message {
    Configured,
    Connected,
    Authorized,
    Share {
        accepted: u64,
        rejected: u64,
    },
    VersionMask(u32),
    /// The pool set the share difficulty with `mining.set_difficulty`.
    ///
    /// This is the only message that changes the difficulty.
    Difficulty(f64),
    /// The pool answered `Client::send_suggest_difficulty`, sent as a request
    /// (feature `suggest-difficulty-request`). Never reported without it.
    ///
    /// The answer does not change the difficulty, whatever it says: pools that
    /// take the suggestion set it with `mining.set_difficulty`, reported as
    /// [`Message::Difficulty`], and some never answer at all.
    ///
    /// `result` is `Ok(true)` when the pool accepted the suggestion, `Ok(false)`
    /// when it declined without a reason, [`Error::Pool`] when it declined
    /// with one, and any other error when the answer could not be parsed.
    DifficultySuggestion {
        /// The difficulty that was suggested.
        difficulty: u32,
        result: Result<bool>,
    },
    /// A `mining.notify` was received; [`Client::work`] now returns it.
    ///
    /// With `clean_jobs` set, the pool asks for every job built from earlier
    /// work to be dropped.
    Work {
        clean_jobs: bool,
    },
}

impl<C: Read + ReadReady + Write, const RX_BUF_SIZE: usize, const TX_BUF_SIZE: usize>
    Client<C, RX_BUF_SIZE, TX_BUF_SIZE>
{
    pub fn new(network_conn: C) -> Client<C, RX_BUF_SIZE, TX_BUF_SIZE> {
        Client {
            network_conn,
            rx_buf: [0; RX_BUF_SIZE],
            rx_free_pos: 0,
            tx_buf: [0; TX_BUF_SIZE],
            #[cfg(feature = "alloc")]
            reqs: BTreeMap::new(),
            #[cfg(not(feature = "alloc"))]
            reqs: FnvIndexMap::new(),
            job_creator: JobCreator::default(),
            configuration: None,
            subscriptions: Vec::new(),
            shares_accepted: 0,
            shares_rejected: 0,
            req_id: 0,
            connected: false,
            authorized: false,
            rx_resync: false,
            user: String::new(),
            #[cfg(feature = "suggest-difficulty-request")]
            suggestion: None,
        }
    }
}

impl<C: Read + ReadReady + Write, const RX_BUF_SIZE: usize, const TX_BUF_SIZE: usize>
    Client<C, RX_BUF_SIZE, TX_BUF_SIZE>
{
    pub fn enable_software_rolling(&mut self, version: bool, extranonce2: bool, ntime: bool) {
        self.job_creator.version_rolling = version;
        self.job_creator.extranonce2_rolling = extranonce2;
        self.job_creator.ntime_rolling = ntime;
        debug!(
            "Software Rolling Enabled : version: {}, extranonce2: {}, ntime: {}",
            version, extranonce2, ntime
        );
    }

    pub async fn roll_job(&mut self) -> Result<Job> {
        self.job_creator.roll()
    }

    /// The work from the latest `mining.notify`, or `None` before the first one.
    ///
    /// This is what [`Client::roll_job`] builds jobs from. It gives access to
    /// the parts a [`Job`] does not carry, such as the coinbase halves.
    pub fn work(&self) -> Option<&Work> {
        self.job_creator.work()
    }

    /// The extranonce1 assigned by the pool in the `mining.subscribe` response.
    ///
    /// Empty until [`Message::Connected`] has been reported.
    pub fn extranonce1(&self) -> &[u8] {
        self.job_creator.extranonce1()
    }

    /// The extranonce2 size, in bytes, from the `mining.subscribe` response.
    ///
    /// Zero until [`Message::Connected`] has been reported.
    pub fn extranonce2_size(&self) -> usize {
        self.job_creator.extranonce2_size()
    }

    /// # Poll for a Message from the Pool
    ///
    /// Parses at most one message out of the receive buffer, then tops the
    /// buffer up from the network.
    ///
    /// ## Failure behaviour
    ///
    /// Malformed peer input is reported as an [`Error`], never as a panic, in
    /// both the `heapless` and the `alloc` builds. The frame that caused the
    /// error is consumed before the error is returned, so the next call
    /// resumes on the following frame rather than failing on the same bytes
    /// forever.
    ///
    /// A frame longer than `RX_BUF_SIZE` can never be terminated, so it is
    /// dropped with [`Error::LineTooLong`] and the client resynchronizes on the
    /// next terminator instead of stalling on a zero-length read.
    ///
    /// Client state is only updated once a frame has been fully validated, so
    /// a rejected frame leaves the session as it was.
    ///
    /// A connection closed by the pool, seen as a ready transport that reads
    /// zero bytes, is reported as [`Error::Network`] once every frame already
    /// received has been returned.
    pub async fn poll_message(&mut self) -> Result<Option<Message>> {
        if self.rx_resync {
            match self.rx_buf[..self.rx_free_pos]
                .iter()
                .position(|&c| c == b'\n')
            {
                Some(pos) => {
                    self.rx_buf.copy_within(pos + 1..self.rx_free_pos, 0);
                    self.rx_free_pos -= pos + 1;
                    self.rx_resync = false;
                }
                // Still inside the over-long frame.
                None => self.rx_free_pos = 0,
            }
        }

        let mut msg = None;
        let mut start = 0;
        // Errors are recorded rather than returned on the spot: the loop has
        // already consumed the offending frame, and the buffer still needs to
        // be compacted before we hand the error to the caller.
        let mut result = Ok(());

        macro_rules! fail {
            ($e:expr) => {{
                result = Err($e);
                break;
            }};
        }
        macro_rules! consume {
            ($e:expr) => {
                match $e {
                    Ok(v) => v,
                    Err(e) => fail!(e),
                }
            };
        }

        while let Some(mut stop) = self.rx_buf[start..self.rx_free_pos]
            .iter()
            .position(|&c| c == b'\n')
        {
            stop += start;
            let line = &self.rx_buf[start..stop];
            trace!("Start: {}, Stop: {}", start, stop);
            debug!(
                "Received Message [{}..{}], free pos: {}",
                start, stop, self.rx_free_pos
            );
            // Consume the frame before acting on it. Leaving it buffered while
            // returning its error would make every later poll re-parse the same
            // bytes and fail the same way.
            start = stop + 1;
            // Has to come before any parsing, which recurses on nested values.
            if let Err(e) = check_nesting(line) {
                warn!("Dropping a frame with too many arrays and objects");
                fail!(e);
            }
            // Replies to authorize and submit can echo the user back, so they are
            // classified like the requests before anything is logged.
            let parsed_id = response::parse_id(line);
            let inbound = match &parsed_id {
                Ok(Some(id)) => match self.reqs.get(id) {
                    Some(ReqKind::Authorize) | Some(ReqKind::Submit) => Sensitivity::Secret,
                    _ => Sensitivity::Public,
                },
                _ => Sensitivity::Public,
            };
            debug!("<< {}", inbound.loggable(line));
            // One line per request: the map itself has no `defmt::Format` impl.
            for (id, kind) in &self.reqs {
                debug!("unresponded req #{}: {:?}", id, kind);
            }
            if let Some(id) = consume!(parsed_id) {
                // it's a Response
                #[cfg(feature = "suggest-difficulty-request")]
                if let Some(suggestion) = self.suggestion.take_if(|s| s.id == id) {
                    // Parse errors are reported in the message rather than
                    // returned: the caller has to know which request failed.
                    let result = response::parse_suggest_difficulty(line);
                    match &result {
                        Ok(true) => {
                            info!("Suggested Difficulty {} Accepted", suggestion.difficulty)
                        }
                        _ => info!(
                            "Suggested Difficulty {} Not Accepted: {:?}",
                            suggestion.difficulty, result
                        ),
                    }
                    msg = Some(Message::DifficultySuggestion {
                        difficulty: suggestion.difficulty,
                        result,
                    });
                    break;
                }
                // Settled even if the reply fails to parse, so a bad one can't hold its slot.
                #[cfg(feature = "alloc")]
                let req = self.reqs.remove(&id);
                // Order is irrelevant: requests are only ever looked up by id.
                #[cfg(not(feature = "alloc"))]
                let req = self.reqs.swap_remove(&id);
                match req {
                    Some(ReqKind::Configure) => {
                        self.configuration = Some(consume!(response::parse_configure(line)));
                        info!("Stratum v1 Client Configured");
                        msg = Some(Message::Configured);
                    }
                    Some(ReqKind::Connect) => {
                        let conn = consume!(response::parse_connect(line));
                        consume!(self
                            .job_creator
                            .set_extranonces(conn.extranonce1, conn.extranonce2_size));
                        self.subscriptions = conn.subscriptions;
                        self.connected = true;
                        info!("Stratum v1 Client Connected");
                        msg = Some(Message::Connected);
                    }
                    Some(ReqKind::Authorize) => {
                        if consume!(response::parse_authorize(line)) {
                            self.authorized = true;
                            info!("Stratum v1 Client Authorized");
                            msg = Some(Message::Authorized);
                        }
                    }
                    Some(ReqKind::Submit) => {
                        match response::parse_submit(line) {
                            Ok(_) => {
                                self.shares_accepted += 1;
                                info!(
                                    "Share #{} Accepted, count: {}/{}",
                                    id, self.shares_accepted, self.shares_rejected
                                );
                            }
                            Err(Error::Pool {
                                code: c, // TODO: use this code to differentiate why share has been rejected
                                message: _,
                                detail: _,
                            }) => {
                                self.shares_rejected += 1;
                                info!(
                                    "Share #{} Rejected, count: {}/{}, code: {}",
                                    id, self.shares_accepted, self.shares_rejected, c
                                );
                            }
                            Err(e) => fail!(e),
                        }
                        msg = Some(Message::Share {
                            accepted: self.shares_accepted,
                            rejected: self.shares_rejected,
                        });
                    }
                    None => fail!(Error::IdNotFound(id)),
                }
            } else {
                // it's a Notification
                match notification::parse_method(line) {
                    Ok(Notification::SetVersionMask) => {
                        let mask = consume!(notification::parse_set_version_mask(line));
                        self.job_creator.set_version_mask(mask);
                        msg = Some(Message::VersionMask(mask));
                        info!("Set Version Mask: 0x{:x}", mask);
                    }
                    Ok(Notification::SetDifficulty) => {
                        let diff = consume!(notification::parse_set_difficulty(line));
                        msg = Some(Message::Difficulty(diff));
                        info!("Set Difficulty: {}", diff);
                    }
                    Ok(Notification::Notify) => {
                        let work = consume!(notification::parse_notify(line));
                        let clean_jobs = work.clean_jobs;
                        // The whole work can run to kilobytes of coinbase, so it
                        // is only dumped at debug level.
                        info!(
                            "New Work: job {}, clean_jobs: {}, coinbase: {}+{} bytes, {} merkle branches",
                            work.job_id.as_str(),
                            clean_jobs,
                            work.coinb1.len(),
                            work.coinb2.len(),
                            work.merkle_branch.len()
                        );
                        debug!("{:?}", work);
                        consume!(self.job_creator.set_work(work));
                        msg = Some(Message::Work { clean_jobs });
                    }
                    Err(e) => error!("Failed to parse notification: {:?}", e),
                }
            }
            if msg.is_some() {
                break;
            }
        }
        // trace!("start: {}, free pos: {}", start, self.rx_free_pos);
        if start > 0 && self.rx_free_pos > start {
            debug!("copy {} bytes @0", self.rx_free_pos - start);
            self.rx_buf.copy_within(start..self.rx_free_pos, 0);
            self.rx_free_pos -= start;
        } else if start == self.rx_free_pos {
            self.rx_free_pos = 0;
        }

        // Only now, with the offending frame gone from the buffer, is it safe
        // to surface the failure.
        result?;

        if self.rx_free_pos == RX_BUF_SIZE {
            // The buffer is full and holds no terminator, so no terminator can
            // ever arrive for this frame. Reading again would only ask the
            // transport to fill a zero-length slice, forever.
            warn!("Dropping over-long frame of {} bytes", self.rx_free_pos);
            self.rx_free_pos = 0;
            self.rx_resync = true;
            return Err(Error::LineTooLong);
        }

        if self.network_conn.read_ready().map_err(|_| Error::Network)? {
            let n = self
                .network_conn
                .read(self.rx_buf[self.rx_free_pos..].as_mut())
                .await
                .map_err(|_| Error::Network)?;
            // A chunk can span several frames, so only its size is logged here.
            debug!("read {} bytes @{}", n, self.rx_free_pos);
            // The slice is never empty here, so reading nothing means the pool
            // closed the connection. A message parsed above is still handed
            // over; the close is reported once the buffered frames are drained.
            if n == 0 && msg.is_none() {
                return Err(Error::Network);
            }
            self.rx_free_pos += n;
        }
        Ok(msg)
    }

    #[cfg(feature = "alloc")]
    fn prepare_req(&mut self, req_kind: ReqKind) {
        self.req_id += 1;
        self.reqs.insert(self.req_id, req_kind);
    }
    #[cfg(not(feature = "alloc"))]
    fn prepare_req(&mut self, req_kind: ReqKind) -> Result<()> {
        self.req_id += 1;
        self.reqs
            .insert(self.req_id, req_kind)
            .map_err(|_| Error::MapFull)?;
        Ok(())
    }

    /// Terminate and write the serialized request sitting in the transmit buffer.
    /// `sensitivity` is required so that every new request has to choose one.
    async fn send(&mut self, len: usize, sensitivity: Sensitivity) -> Result<()> {
        // The serializer may fill the buffer completely; the terminator needs
        // one byte beyond that.
        if len >= TX_BUF_SIZE {
            return Err(Error::JsonBufferFull);
        }
        self.tx_buf[len] = 0x0a;
        debug!(">> {}", sensitivity.loggable(&self.tx_buf[..len + 1]));
        self.network_conn
            .write_all(&self.tx_buf[..len + 1])
            .await
            .map_err(|_| Error::Network)
    }

    /// # Configure Client
    ///
    /// ## Parameters
    ///
    /// exts: a list of extensions to configure.
    ///
    pub async fn send_configure(&mut self, exts: Extensions) -> Result<()> {
        if self.configuration.is_some() {
            return Err(Error::AlreadyConfigured);
        }
        #[cfg(feature = "alloc")]
        self.prepare_req(ReqKind::Configure);
        #[cfg(not(feature = "alloc"))]
        self.prepare_req(ReqKind::Configure)?;
        let n = request::configure(self.req_id, exts, self.tx_buf.as_mut_slice())?;
        debug!("Send Configure: {} bytes, id = {}", n, self.req_id);
        self.send(n, Sensitivity::Public).await
    }

    /// # Suggest Difficulty to Server
    ///
    /// ## Parameters
    ///
    /// difficulty: the suggested difficulty.
    ///
    /// ## Answer
    ///
    /// The difficulty changes only when the pool sends `mining.set_difficulty`
    /// ([`Message::Difficulty`]).
    ///
    /// With `suggest-difficulty-request`, an answer from the pool is reported
    /// as [`Message::DifficultySuggestion`]. Many pools never answer; that
    /// costs nothing, and a new suggestion replaces the one still waiting. A
    /// late answer to a replaced suggestion is reported as
    /// [`Error::IdNotFound`].
    ///
    #[cfg(any(
        feature = "suggest-difficulty-notification",
        feature = "suggest-difficulty-request",
    ))]
    pub async fn send_suggest_difficulty(&mut self, difficulty: u32) -> Result<()> {
        if self.configuration.is_none() {
            return Err(Error::NotConfigured);
        }
        #[cfg(feature = "suggest-difficulty-request")]
        let id = {
            self.req_id += 1;
            Some(self.req_id)
        };
        #[cfg(feature = "suggest-difficulty-notification")]
        let id = None;
        let n = request::suggest_difficulty(id, difficulty, self.tx_buf.as_mut_slice())?;
        #[cfg(feature = "suggest-difficulty-request")]
        {
            self.suggestion = Some(PendingSuggestion {
                id: self.req_id,
                difficulty,
            });
        }
        debug!("Send Suggest Difficulty: {} bytes, id = {}", n, self.req_id);
        self.send(n, Sensitivity::Public).await
    }

    /// # Connect Client
    ///
    /// ## Parameters
    ///
    /// identifier: a string to identify the client to the pool.
    ///
    pub async fn send_connect(&mut self, identifier: Option<tstring!(32)>) -> Result<()> {
        if self.configuration.is_none() {
            return Err(Error::NotConfigured);
        }
        if self.connected {
            return Err(Error::AlreadyConnected);
        }
        #[cfg(feature = "alloc")]
        self.prepare_req(ReqKind::Connect);
        #[cfg(not(feature = "alloc"))]
        self.prepare_req(ReqKind::Connect)?;
        let n = request::connect(self.req_id, identifier, self.tx_buf.as_mut_slice())?;
        debug!("Send Connect: {} bytes, id = {}", n, self.req_id);
        self.send(n, Sensitivity::Public).await
    }

    /// # Authorize Client
    ///
    /// ## Parameters
    ///
    /// user: a string with user name.
    ///       Usually composed by `"<UserName>.<WorkerName>"`.
    ///
    /// pass: a string with user password.
    ///
    pub async fn send_authorize(&mut self, user: tstring!(64), pass: tstring!(64)) -> Result<()> {
        if !self.connected {
            return Err(Error::NotConnected);
        }
        if self.authorized {
            return Err(Error::AlreadyAuthorized);
        }
        #[cfg(feature = "alloc")]
        self.prepare_req(ReqKind::Authorize);
        #[cfg(not(feature = "alloc"))]
        self.prepare_req(ReqKind::Authorize)?;
        self.user = user.clone();
        let n = request::authorize(self.req_id, user, pass, self.tx_buf.as_mut_slice())?;
        debug!("Send Authorize: {} bytes, id = {}", n, self.req_id);
        self.send(n, Sensitivity::Secret).await
    }

    /// # Submit a Share
    ///
    /// ## Parameters
    ///
    /// job_id: a string with the Job ID given in the Mining Job Notification.
    ///
    /// extranonce2: a slice of 8-bits unsigned integer with the share's Extranonce2.
    ///
    /// ntime: a 32-bits unsigned integer with the share's nTime.
    ///
    /// nonce: a 32-bits unsigned integer with the share's nOnce.
    ///
    /// version_bits: an optional 32-bits unsigned integer with the share's version_bits.
    ///
    pub async fn send_submit(&mut self, share: Share) -> Result<()> {
        if !self.authorized {
            return Err(Error::Unauthorized);
        }
        #[cfg(feature = "alloc")]
        self.prepare_req(ReqKind::Submit);
        #[cfg(not(feature = "alloc"))]
        self.prepare_req(ReqKind::Submit)?;
        let n = request::submit(
            self.req_id,
            self.user.clone(),
            share,
            self.tx_buf.as_mut_slice(),
        )?;
        debug!("Send Submit: {} bytes, id = {}", n, self.req_id);
        self.send(n, Sensitivity::Secret).await
    }
}
