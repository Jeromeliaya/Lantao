//! Tracing subscriber bridging Rust logs into Android Logcat (`__android_log_write`),
//! falling back to stderr on non-Android host targets.

use std::sync::Once;
use tracing_subscriber::EnvFilter;

static LOG_INIT: Once = Once::new();

fn build_env_filter(log_level: Option<&str>) -> EnvFilter {
    if let Some(raw) = log_level.map(str::trim).filter(|s| !s.is_empty()) {
        let directive = if raw.contains('=') || raw.contains(',') {
            raw.to_owned()
        } else {
            format!("lantao_proxy={raw},lantao_android={raw}")
        };
        if let Ok(filter) = EnvFilter::try_new(&directive) {
            return filter;
        }
    }
    EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("lantao_proxy=info,lantao_android=info"))
}

/// Initializes process-wide tracing once. Subsequent calls are safe no-ops.
pub fn init_logging(log_level: Option<&str>) {
    LOG_INIT.call_once(|| {
        let filter = build_env_filter(log_level);
        init_platform_subscriber(filter);
    });
}

#[cfg(target_os = "android")]
fn init_platform_subscriber(filter: EnvFilter) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .without_time()
        .with_target(true)
        .with_writer(android_impl::LogcatMakeWriter)
        .try_init();
}

#[cfg(not(target_os = "android"))]
fn init_platform_subscriber(filter: EnvFilter) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

#[cfg(target_os = "android")]
mod android_impl {
    use std::ffi::{c_char, c_int};
    use std::io::{self, Write};
    use tracing::{Level, Metadata};
    use tracing_subscriber::fmt::MakeWriter;

    const ANDROID_LOG_VERBOSE: c_int = 2;
    const ANDROID_LOG_DEBUG: c_int = 3;
    const ANDROID_LOG_INFO: c_int = 4;
    const ANDROID_LOG_WARN: c_int = 5;
    const ANDROID_LOG_ERROR: c_int = 6;

    // Android logcat truncates individual entries around ~4000 bytes.
    const MAX_LOGCAT_CHUNK: usize = 3800;
    const LOG_TAG: &[u8] = b"LantaoProxy\0";

    extern "C" {
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }

    pub struct LogcatMakeWriter;

    pub struct LogcatWriter {
        prio: c_int,
        buf: Vec<u8>,
    }

    fn level_to_prio(level: &Level) -> c_int {
        match *level {
            Level::ERROR => ANDROID_LOG_ERROR,
            Level::WARN => ANDROID_LOG_WARN,
            Level::INFO => ANDROID_LOG_INFO,
            Level::DEBUG => ANDROID_LOG_DEBUG,
            Level::TRACE => ANDROID_LOG_VERBOSE,
        }
    }

    impl<'a> MakeWriter<'a> for LogcatMakeWriter {
        type Writer = LogcatWriter;

        fn make_writer(&'a self) -> Self::Writer {
            LogcatWriter {
                prio: ANDROID_LOG_INFO,
                buf: Vec::with_capacity(256),
            }
        }

        fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
            LogcatWriter {
                prio: level_to_prio(meta.level()),
                buf: Vec::with_capacity(256),
            }
        }
    }

    impl LogcatWriter {
        fn emit(&mut self) {
            while matches!(self.buf.last(), Some(b'\n' | b'\r')) {
                self.buf.pop();
            }
            if self.buf.is_empty() {
                return;
            }
            for byte in &mut self.buf {
                if *byte == 0 {
                    *byte = b' ';
                }
            }

            let mut offset = 0;
            while offset < self.buf.len() {
                let mut end = (offset + MAX_LOGCAT_CHUNK).min(self.buf.len());
                // Avoid splitting inside a multi-byte UTF-8 sequence when possible.
                if end < self.buf.len() {
                    while end > offset && (self.buf[end] & 0b1100_0000) == 0b1000_0000 {
                        end -= 1;
                    }
                    if end == offset {
                        end = (offset + MAX_LOGCAT_CHUNK).min(self.buf.len());
                    }
                }
                let mut chunk = Vec::with_capacity(end - offset + 1);
                chunk.extend_from_slice(&self.buf[offset..end]);
                chunk.push(0);
                unsafe {
                    let _ = __android_log_write(
                        self.prio,
                        LOG_TAG.as_ptr() as *const c_char,
                        chunk.as_ptr() as *const c_char,
                    );
                }
                offset = end;
            }
            self.buf.clear();
        }
    }

    impl Write for LogcatWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.buf.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.emit();
            Ok(())
        }
    }

    impl Drop for LogcatWriter {
        fn drop(&mut self) {
            self.emit();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::build_env_filter;

    #[test]
    fn filter_accepts_simple_level_and_directive() {
        let _ = build_env_filter(Some("debug"));
        let _ = build_env_filter(Some("lantao_proxy=trace,lantao_android=debug"));
        let _ = build_env_filter(Some(""));
        let _ = build_env_filter(None);
    }
}
