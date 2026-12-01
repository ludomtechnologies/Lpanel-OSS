use std::{sync::Arc, time::Duration};

use data_encoding::HEXLOWER;
use lpanel_proto::{
    ErrorCode, ResponseError,
    validate::{self, RebuildState},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Map, Value, json};
use tokio::{
    sync::{Mutex, MutexGuard},
    time::{Instant, sleep_until, timeout_at},
};

use crate::operations::timed_out;

pub(super) const SESSION_TTL: Duration = Duration::from_secs(300);
pub(super) const MAX_SESSION_BYTES: usize = 16 * 1024 * 1024;
const EMPTY_CHUNK_BYTES: usize = br#"{"accounts":[],"sites":[]}"#.len();

// One session in the root agent's memory, shared by all authenticated connections.
// Restarting the agent discards it.
#[derive(Default)]
pub(crate) struct Sessions(Mutex<Option<Session>>);

pub(super) struct Session {
    id: String,
    expires: Instant,
    chunks: u32,
    next_index: u32,
    bytes: usize,
    state: Arc<RebuildState>,
    expiry_task: tokio::task::AbortHandle,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.expiry_task.abort();
    }
}

impl Sessions {
    pub(crate) async fn begin(
        self: &Arc<Self>,
        params: &Map<String, Value>,
        deadline: Instant,
    ) -> Result<Value, ResponseError> {
        let chunks = validate::rebuild_begin_params(params)?;
        if chunks as usize > MAX_SESSION_BYTES / EMPTY_CHUNK_BYTES {
            return Err(ResponseError::new(
                ErrorCode::Validation,
                "declared rebuild chunks cannot fit within 16 MiB",
            ));
        }
        let mut random = [0; 16];
        SystemRandom::new().fill(&mut random).map_err(|_| {
            ResponseError::new(ErrorCode::Internal, "cannot generate rebuild session ID")
        })?;
        let id = HEXLOWER.encode(&random);
        let mut active = self.lock(deadline).await?;
        let expires = Instant::now() + SESSION_TTL;
        // Cancel the replaced session's timer when its state is dropped.
        let sessions = Arc::downgrade(self);
        let session_id = id.clone();
        let expiry_task = tokio::spawn(async move {
            sleep_until(expires).await;
            if let Some(sessions) = sessions.upgrade() {
                let mut active = sessions.0.lock().await;
                if active
                    .as_ref()
                    .is_some_and(|session| session.id == session_id)
                {
                    *active = None;
                }
            }
        });
        *active = Some(Session {
            id: id.clone(),
            expires,
            chunks,
            next_index: 0,
            bytes: 0,
            state: Arc::default(),
            expiry_task: expiry_task.abort_handle(),
        });
        Ok(json!({"session_id": id}))
    }

    pub(crate) async fn append(
        &self,
        params: &Map<String, Value>,
        deadline: Instant,
    ) -> Result<Value, ResponseError> {
        let (id, index, mut chunk) = validate::rebuild_append_params(params)?;
        let bytes = serde_json::to_vec(&chunk)
            .map_err(|error| ResponseError::new(ErrorCode::Internal, error.to_string()))?
            .len();
        let mut active = self.lock(deadline).await?;
        let session = find(&mut active, id)?;
        if session.next_index == session.chunks || index != session.next_index {
            return Err(ResponseError::new(
                ErrorCode::Conflict,
                "unexpected rebuild chunk index",
            ));
        }
        if session.bytes + bytes > MAX_SESSION_BYTES {
            return Err(ResponseError::new(
                ErrorCode::Validation,
                "rebuild session exceeds 16 MiB",
            ));
        }
        // Planning can only clone the state after the last declared chunk.
        let state = Arc::get_mut(&mut session.state).ok_or_else(|| {
            ResponseError::new(
                ErrorCode::Internal,
                "rebuild session state is already shared",
            )
        })?;
        state.accounts.append(&mut chunk.accounts);
        state.sites.append(&mut chunk.sites);
        session.bytes += bytes;
        session.next_index += 1;
        Ok(json!({"next_index": session.next_index}))
    }

    pub(super) async fn complete(
        &self,
        id: &str,
        deadline: Instant,
    ) -> Result<Arc<RebuildState>, ResponseError> {
        let mut active = self.lock(deadline).await?;
        Ok(complete_session(&mut active, id)?.state.clone())
    }

    // Prevent a replacement between the final session check and commit.
    pub(super) async fn pin(
        &self,
        id: &str,
        deadline: Instant,
    ) -> Result<(MutexGuard<'_, Option<Session>>, Instant), ResponseError> {
        let mut active = self.lock(deadline).await?;
        let expires = complete_session(&mut active, id)?.expires;
        Ok((active, expires))
    }

    async fn lock(
        &self,
        deadline: Instant,
    ) -> Result<MutexGuard<'_, Option<Session>>, ResponseError> {
        let active = timeout_at(deadline, self.0.lock())
            .await
            .map_err(|_| timed_out())?;
        if Instant::now() >= deadline {
            return Err(timed_out());
        }
        Ok(active)
    }
}

fn complete_session<'a>(
    active: &'a mut Option<Session>,
    id: &str,
) -> Result<&'a Session, ResponseError> {
    let session = find(active, id)?;
    if session.next_index != session.chunks {
        return Err(ResponseError::new(
            ErrorCode::Conflict,
            "rebuild session is incomplete",
        ));
    }
    Ok(session)
}

fn find<'a>(active: &'a mut Option<Session>, id: &str) -> Result<&'a mut Session, ResponseError> {
    if active
        .as_ref()
        .is_some_and(|session| Instant::now() >= session.expires)
    {
        *active = None;
    }
    active
        .as_mut()
        .filter(|session| session.id == id)
        .ok_or_else(|| {
            ResponseError::new(ErrorCode::NotFound, "rebuild session is missing or expired")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{task::yield_now, time::advance};

    #[tokio::test(start_paused = true)]
    async fn idle_payload_expires_and_impossible_chunks_leave_the_session_intact() {
        let sessions = Arc::new(Sessions::default());
        let begin = |chunks: usize| json!({"chunks": chunks});
        let deadline = Instant::now() + SESSION_TTL * 2;
        let first = sessions
            .begin(begin(1).as_object().unwrap(), deadline)
            .await
            .unwrap();
        assert!(
            sessions
                .begin(
                    begin(MAX_SESSION_BYTES / EMPTY_CHUNK_BYTES + 1)
                        .as_object()
                        .unwrap(),
                    deadline,
                )
                .await
                .is_err()
        );
        assert_eq!(
            sessions.0.lock().await.as_ref().unwrap().id,
            first["session_id"]
        );

        advance(SESSION_TTL / 2).await;
        let second = sessions
            .begin(begin(1).as_object().unwrap(), deadline)
            .await
            .unwrap();
        advance(SESSION_TTL / 2).await;
        assert_eq!(
            sessions.0.lock().await.as_ref().unwrap().id,
            second["session_id"]
        );
        advance(SESSION_TTL / 2).await;
        yield_now().await;
        assert!(sessions.0.lock().await.is_none());
    }
}
