#![cfg_attr(doc, doc = include_str!("../README.md"))]
#![doc(html_logo_url = "https://cdnweb.devolutions.net/images/projects/devolutions/logos/devolutions-icon-shadow.svg")]

/// Dynamic virtual channel listener name per MS-RDPEAI §2.1.
pub const CHANNEL_NAME: &str = "AUDIO_INPUT";

pub mod client;
pub mod pdu;
pub mod server;

pub use ironrdp_rdpsnd::pdu::{AudioFormat, WaveFormat};

pub(crate) fn matches_for_negotiation(a: &ironrdp_rdpsnd::pdu::AudioFormat, b: &ironrdp_rdpsnd::pdu::AudioFormat) -> bool {
    use ironrdp_rdpsnd::pdu::WaveFormat;
    let identity = a.format == b.format && a.n_channels == b.n_channels && a.n_samples_per_sec == b.n_samples_per_sec
        && a.bits_per_sample == b.bits_per_sample && a.data == b.data;
    identity && (a.format == WaveFormat::PCM || (a.n_avg_bytes_per_sec == b.n_avg_bytes_per_sec && a.n_block_align == b.n_block_align))
}
