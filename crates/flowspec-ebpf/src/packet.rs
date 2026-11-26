use aya_ebpf::bindings::xdp_md;
use aya_ebpf::helpers::{bpf_xdp_load_bytes, bpf_xdp_store_bytes};
use aya_ebpf::programs::{TcContext, XdpContext};

pub trait PktIo {
    fn len(&self) -> usize;
    fn read_u8(&self, offset: usize) -> Option<u8>;
    fn read_into(&self, offset: usize, dst: &mut [u8]) -> bool;
    /// Returns true only when the store reached the packet; a failed store
    /// leaves the packet untouched and must not be reported as applied.
    fn write_u8(&self, offset: usize, value: u8) -> bool;

    fn read_be16(&self, offset: usize) -> Option<u16> {
        let high = self.read_u8(offset)?;
        let low = self.read_u8(offset.checked_add(1)?)?;
        Some(u16::from_be_bytes([high, low]))
    }
}

pub struct XdpPacket {
    ctx: *mut xdp_md,
    data: usize,
    data_end: usize,
}

impl XdpPacket {
    pub fn new(ctx: &XdpContext) -> Self {
        Self {
            ctx: ctx.ctx,
            data: ctx.data(),
            data_end: ctx.data_end(),
        }
    }
}

impl PktIo for XdpPacket {
    fn len(&self) -> usize {
        self.data_end.saturating_sub(self.data)
    }

    fn read_u8(&self, offset: usize) -> Option<u8> {
        let offset = u32::try_from(offset).ok()?;
        let mut value = [0u8; 1];
        // SAFETY: `ctx` is this invocation's XDP metadata. The helper
        // bounds-checks the runtime offset against the packet itself, so no
        // pointer arithmetic that the verifier would have to prove is needed
        // (offsets such as the parsed l3_offset reach here with no provable
        // bound, and `data + offset` on such a scalar is rejected with
        // "math between pkt pointer and register with unbounded min value").
        let rc = unsafe { bpf_xdp_load_bytes(self.ctx, offset, value.as_mut_ptr().cast(), 1) };
        (rc == 0).then_some(value[0])
    }

    fn read_into(&self, offset: usize, dst: &mut [u8]) -> bool {
        let offset = match u32::try_from(offset) {
            Ok(offset) => offset,
            Err(_) => return false,
        };
        let len = match u32::try_from(dst.len()) {
            Ok(len) => len,
            Err(_) => return false,
        };
        // SAFETY: `ctx` is this invocation's XDP metadata and `dst` is a live
        // stack buffer of `len` bytes.
        let result = unsafe { bpf_xdp_load_bytes(self.ctx, offset, dst.as_mut_ptr().cast(), len) };
        result == 0
    }

    fn write_u8(&self, offset: usize, value: u8) -> bool {
        let Ok(offset) = u32::try_from(offset) else {
            return false;
        };
        let mut bytes = [value];
        // SAFETY: as in read_u8: the helper bounds-checks the runtime offset.
        unsafe { bpf_xdp_store_bytes(self.ctx, offset, bytes.as_mut_ptr().cast(), 1) == 0 }
    }
}

pub struct TcPacket<'a> {
    ctx: &'a TcContext,
}

impl<'a> TcPacket<'a> {
    pub fn new(ctx: &'a TcContext) -> Self {
        Self { ctx }
    }
}

impl PktIo for TcPacket<'_> {
    fn len(&self) -> usize {
        self.ctx.len() as usize
    }

    fn read_u8(&self, offset: usize) -> Option<u8> {
        self.ctx.load::<u8>(offset).ok()
    }

    fn read_into(&self, offset: usize, dst: &mut [u8]) -> bool {
        // aya clamps the helper length to the remaining packet
        // (sk_buff.rs: len.min(dst.len())), which makes it a runtime range
        // the kernel rejects when it can include 0 ("R4 invalid zero-sized
        // read"). Bound the read here so the helper length stays the
        // constant slice length; a packet too short for the slice reports
        // false exactly like the helper's short read would.
        let Some(end) = offset.checked_add(dst.len()) else {
            return false;
        };
        if end > self.len() {
            return false;
        }
        match self.ctx.load_bytes(offset, dst) {
            Ok(read) => read == dst.len(),
            Err(_) => false,
        }
    }

    fn write_u8(&self, offset: usize, value: u8) -> bool {
        self.ctx.store::<u8>(offset, &value, 0).is_ok()
    }
}
