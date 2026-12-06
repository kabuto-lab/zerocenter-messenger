use crate::error::HandshakePhase;
use futures::{
    future::{select, Either},
    Future,
};
use std::time::Duration;

pub(crate) const PHASE_BUDGET: Duration = Duration::from_secs(10);

/// Dropping the losing future also drops its TLS/socket state. This timer is
/// runtime independent, like the enclosing libp2p transport's aggregate timer.
pub(crate) async fn within<F: Future>(
    phase: HandshakePhase,
    future: F,
) -> Result<F::Output, HandshakePhase> {
    match select(Box::pin(future), futures_timer::Delay::new(PHASE_BUDGET)).await {
        Either::Left((result, _timer)) => Ok(result),
        Either::Right(((), _cancelled)) => Err(phase),
    }
}
