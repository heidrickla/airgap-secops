//! Event log subscriptions: `EvtSubscribe` in pull mode with a signal
//! event, `EvtNext` in batches, `EvtRender` to event XML, and a bookmark
//! updated with each event and rendered after each batch.

use std::io;
use std::time::Duration;

use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, WAIT_OBJECT_0};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EVT_VARIANT, EvtChannelConfigEnabled, EvtClose, EvtCreateBookmark,
    EvtGetChannelConfigProperty, EvtNext, EvtNextChannelPath, EvtOpenChannelConfig,
    EvtOpenChannelEnum, EvtRender, EvtRenderBookmark, EvtRenderEventXml, EvtSubscribe,
    EvtSubscribeStartAfterBookmark, EvtSubscribeStartAtOldestRecord, EvtSubscribeToFutureEvents,
    EvtUpdateBookmark,
};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
use windows::core::PCWSTR;

use super::{Owned, from_wide, wide};
use crate::win::channels::{Channel, ChannelCatalog};
use crate::win::collector::{Batch, EventSource, Start, Subscription};

struct Evt(EVT_HANDLE);

impl Drop for Evt {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0.0 != 0 {
            // SAFETY: owned handle, closed once.
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

// SAFETY: event log handles may be used from any thread, one at a time;
// each subscription is owned by one collector thread.
unsafe impl Send for Evt {}
unsafe impl Send for Owned {}

fn io_err(e: windows::core::Error) -> io::Error {
    io::Error::other(e.message())
}

fn render(context: Option<EVT_HANDLE>, h: EVT_HANDLE, flags: u32) -> io::Result<String> {
    let mut used = 0u32;
    let mut count = 0u32;
    // SAFETY: a size query with no buffer, then a render into one of the asked size.
    unsafe {
        if let Err(e) = EvtRender(context, h, flags, 0, None, &mut used, &mut count)
            && e.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
        {
            return Err(io_err(e));
        }
        let mut buf = vec![0u16; (used as usize).div_ceil(2) + 1];
        EvtRender(
            context,
            h,
            flags,
            (buf.len() * 2) as u32,
            Some(buf.as_mut_ptr().cast()),
            &mut used,
            &mut count,
        )
        .map_err(io_err)?;
        Ok(from_wide(&buf))
    }
}

pub struct EvtSubscription {
    sub: Evt,
    signal: Owned,
    bookmark: Evt,
}

impl Subscription for EvtSubscription {
    fn next_batch(&mut self, max: usize, wait: Duration) -> io::Result<Batch> {
        // SAFETY: handles owned by self; the array holds `max` handles that
        // are each closed after use.
        unsafe {
            if WaitForSingleObject(self.signal.0, wait.as_millis() as u32) != WAIT_OBJECT_0 {
                return Ok(Batch::default());
            }
            let mut raw = vec![0isize; max.max(1)];
            let mut returned = 0u32;
            match EvtNext(self.sub.0, &mut raw, 0, 0, &mut returned) {
                Ok(()) => {}
                Err(e) if e.code() == ERROR_NO_MORE_ITEMS.to_hresult() => {
                    let _ = ResetEvent(self.signal.0);
                    return Ok(Batch::default());
                }
                Err(e) => return Err(io_err(e)),
            }
            let handles: Vec<Evt> = raw[..returned as usize]
                .iter()
                .map(|h| Evt(EVT_HANDLE(*h)))
                .collect();
            let mut records = Vec::with_capacity(handles.len());
            for h in &handles {
                match render(None, h.0, EvtRenderEventXml.0) {
                    Ok(x) => records.push(x),
                    Err(e) => tracing::debug!(error = %e, "an event did not render"),
                }
                EvtUpdateBookmark(self.bookmark.0, h.0).map_err(io_err)?;
            }
            let bookmark = render(None, self.bookmark.0, EvtRenderBookmark.0)?;
            Ok(Batch {
                records,
                bookmark: Some(bookmark),
            })
        }
    }
}

pub struct EvtSource;

impl EventSource for EvtSource {
    fn subscribe(
        &mut self,
        channel: &Channel,
        bookmark: Option<&str>,
        start: Start,
    ) -> io::Result<Box<dyn Subscription>> {
        let name = wide(&channel.name);
        let query = wide(&channel.query);
        // SAFETY: the buffers outlive the calls; handles are owned by the result.
        unsafe {
            let signal = Owned(CreateEventW(None, true, true, PCWSTR::null()).map_err(io_err)?);
            let bm = match bookmark {
                Some(b) => {
                    let w = wide(b);
                    EvtCreateBookmark(PCWSTR(w.as_ptr()))
                        .or_else(|_| EvtCreateBookmark(PCWSTR::null()))
                }
                None => EvtCreateBookmark(PCWSTR::null()),
            }
            .map_err(io_err)?;
            let bm = Evt(bm);
            let (flags, after) = match (bookmark.is_some(), start) {
                (true, _) => (EvtSubscribeStartAfterBookmark.0, Some(bm.0)),
                (false, Start::Oldest) => (EvtSubscribeStartAtOldestRecord.0, None),
                (false, Start::Future) => (EvtSubscribeToFutureEvents.0, None),
            };
            let sub = EvtSubscribe(
                None,
                Some(signal.0),
                PCWSTR(name.as_ptr()),
                PCWSTR(query.as_ptr()),
                after,
                None,
                None,
                flags,
            )
            .map_err(|e| {
                io::Error::other(format!("subscribing to {}: {}", channel.name, e.message()))
            })?;
            Ok(Box::new(EvtSubscription {
                sub: Evt(sub),
                signal,
                bookmark: bm,
            }))
        }
    }
}

/// The host's channels, from the event log service.
pub struct EvtCatalog;

impl ChannelCatalog for EvtCatalog {
    fn names(&self) -> Vec<String> {
        let mut out = Vec::new();
        // SAFETY: the enumeration handle is closed on drop; buffers are sized by the API.
        unsafe {
            let Ok(h) = EvtOpenChannelEnum(None, 0) else {
                return out;
            };
            let h = Evt(h);
            let mut buf = vec![0u16; 512];
            loop {
                let mut used = 0u32;
                match EvtNextChannelPath(h.0, Some(&mut buf), &mut used) {
                    Ok(()) => out.push(from_wide(&buf)),
                    Err(e) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {
                        buf = vec![0u16; used as usize + 1];
                    }
                    Err(_) => break,
                }
            }
        }
        out
    }

    fn enabled(&self, name: &str) -> bool {
        let w = wide(name);
        // SAFETY: the variant buffer is aligned and large enough for a boolean property.
        unsafe {
            let Ok(h) = EvtOpenChannelConfig(None, PCWSTR(w.as_ptr()), 0) else {
                return false;
            };
            let h = Evt(h);
            let mut buf = [EVT_VARIANT::default(); 4];
            let mut used = 0u32;
            if EvtGetChannelConfigProperty(
                h.0,
                EvtChannelConfigEnabled,
                0,
                std::mem::size_of_val(&buf) as u32,
                Some(buf.as_mut_ptr()),
                &mut used,
            )
            .is_err()
            {
                return false;
            }
            buf[0].Anonymous.BooleanVal.as_bool()
        }
    }
}
