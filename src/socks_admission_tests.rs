// Deterministic admission cleanup tests included inside socks::tests.
use std::sync::atomic::{AtomicUsize, Ordering};

struct AdmissionIoresponse {
    input: &'static [u8],
    at_flush: bool,
    pending: bool,
    reached: Option<tokio::sync::oneshot::Sender<()>>,
    writes: usize,
}
impl AsyncRead for AdmissionIoresponse {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.input).poll_read(cx, buf)
    }
}
impl AdmissionIoresponse {
    fn inject(&mut self) -> Poll<std::io::Result<usize>> {
        if let Some(tx) = self.reached.take() {
            let _ = tx.send(());
        }
        if self.pending {
            Poll::Pending
        } else {
            Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        }
    }
}
impl AsyncWrite for AdmissionIoresponse {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.writes += 1;
        if self.at_flush {
            Poll::Ready(Ok(bytes.len()))
        } else {
            self.inject()
        }
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.at_flush {
            self.inject().map(|r| r.map(|_| ()))
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
async fn admission_response_failure(at_flush: bool) {
    let charge = crate::resources::DIRECT_SESSION_CHARGE;
    let budget = crate::resources::MemoryBudget::new(charge);
    let acquisitions = AtomicUsize::new(0);
    let mut io = AdmissionIoresponse {
        input: b"CONNECT example.com:443 HTTP/1.1\r\n\r\n",
        at_flush,
        pending: false,
        reached: None,
        writes: 0,
    };
    let error = timeout(
        Duration::from_secs(3),
        prepare_http_inbound(
            &mut io,
            || {
                acquisitions.fetch_add(1, Ordering::SeqCst);
                budget.acquire(charge)
            },
            test_deadline(),
        ),
    )
    .await
    .expect("failure path hung")
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::BrokenPipe
    );
    assert!(io.writes > 0);
    assert_eq!(acquisitions.load(Ordering::SeqCst), 1);
    assert_eq!(budget.snapshot().reserved_bytes, 0);
    let next = budget
        .acquire(charge)
        .expect("failed response leaked credits");
    drop(next);
    assert_eq!(budget.snapshot().reserved_bytes, 0);
}
async fn admission_response_cancel(at_flush: bool) {
    let charge = crate::resources::DIRECT_SESSION_CHARGE;
    let budget = crate::resources::MemoryBudget::new(charge);
    let acquired = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = tokio::sync::oneshot::channel();
    let b = budget.clone();
    let calls = acquired.clone();
    let task = tokio::spawn(async move {
        let mut io = AdmissionIoresponse {
            input: b"CONNECT example.com:443 HTTP/1.1\r\n\r\n",
            at_flush,
            pending: true,
            reached: Some(tx),
            writes: 0,
        };
        prepare_http_inbound(
            &mut io,
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                b.acquire(charge)
            },
            test_deadline(),
        )
        .await
    });
    timeout(Duration::from_secs(3), rx)
        .await
        .expect("never reached response IO")
        .unwrap();
    assert_eq!(acquired.load(Ordering::SeqCst), 1);
    assert_eq!(budget.snapshot().reserved_bytes, charge);
    assert!(!task.is_finished());
    task.abort();
    let error = timeout(Duration::from_secs(3), task)
        .await
        .expect("abort join hung")
        .unwrap_err();
    assert!(error.is_cancelled());
    assert_eq!(budget.snapshot().reserved_bytes, 0);
    let next = budget
        .acquire(charge)
        .expect("cancelled response leaked credits");
    drop(next);
    assert_eq!(budget.snapshot().reserved_bytes, 0);
}
#[tokio::test]
async fn admission_response_write_error_releases_reservation() {
    admission_response_failure(false).await;
}
#[tokio::test]
async fn admission_response_flush_error_releases_reservation() {
    admission_response_failure(true).await;
}
#[tokio::test]
async fn admission_response_cancel_pending_write_releases_reservation() {
    admission_response_cancel(false).await;
}
#[tokio::test]
async fn admission_response_cancel_pending_flush_releases_reservation() {
    admission_response_cancel(true).await;
}
