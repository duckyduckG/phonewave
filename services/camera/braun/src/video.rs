//! Video recording: encodes preview BGRA frames (and optional microphone
//! audio) to MP4 or Matroska via GStreamer.

use std::fs::File;
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::JoinHandle;

/// Bounded queue between the preview loop and the encoder writer thread.
/// Frames are dropped if the encoder falls behind, so the preview never stalls.
const QUEUE_DEPTH: usize = 4;

/// Supported GStreamer video encoder elements, in default preference order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoder {
    V4l2H264,
    V4l2H265,
    V4l2Vp8,
    V4l2Mpeg4,
    X264,
    OpenH264,
}

const ALL_ENCODERS: [Encoder; 6] = [
    Encoder::V4l2H264,
    Encoder::V4l2H265,
    Encoder::V4l2Vp8,
    Encoder::V4l2Mpeg4,
    Encoder::X264,
    Encoder::OpenH264,
];

impl Encoder {
    /// Returns all supported video encoders currently available in GStreamer,
    /// in preference order.
    pub fn available() -> Vec<Self> {
        if !has_binary("gst-launch-1.0") {
            return Vec::new();
        }
        ALL_ENCODERS
            .into_iter()
            .filter(|encoder| has_gst_element(encoder.name()))
            .collect()
    }

    /// Probes the first available GStreamer video encoder in preference order.
    pub fn detect() -> Result<Self, String> {
        if !has_binary("gst-launch-1.0") {
            return Err("gst-launch-1.0 is not installed".into());
        }
        for encoder in ALL_ENCODERS {
            if has_gst_element(encoder.name()) {
                return Ok(encoder);
            }
        }
        Err("no supported GStreamer video encoder found".into())
    }

    /// Resolves a GStreamer element name to an `Encoder`.
    pub fn from_name(name: &str) -> Option<Self> {
        ALL_ENCODERS
            .into_iter()
            .find(|encoder| encoder.name() == name)
    }

    /// Selects a preferred encoder by name, or auto-detects when empty or `"auto"`.
    pub fn select(preferred: &str) -> Result<Self, String> {
        if preferred.is_empty() || preferred == "auto" {
            return Self::detect();
        }
        if !has_binary("gst-launch-1.0") {
            return Err("gst-launch-1.0 is not installed".into());
        }
        let encoder = Self::from_name(preferred)
            .ok_or_else(|| format!("unsupported video encoder: {preferred}"))?;
        if !has_gst_element(encoder.name()) {
            return Err(format!("video encoder {} is not available", encoder.name()));
        }
        Ok(encoder)
    }

    pub fn name(self) -> &'static str {
        match self {
            Encoder::V4l2H264 => "v4l2h264enc",
            Encoder::V4l2H265 => "v4l2h265enc",
            Encoder::V4l2Vp8 => "v4l2vp8enc",
            Encoder::V4l2Mpeg4 => "v4l2mpeg4enc",
            Encoder::X264 => "x264enc",
            Encoder::OpenH264 => "openh264enc",
        }
    }

    /// GStreamer pipeline fragment from `videoconvert` output to the parser/muxer.
    fn pipeline_args(self) -> &'static [&'static str] {
        match self {
            Encoder::V4l2H264 => &["video/x-raw,format=NV12", "!", "v4l2h264enc"],
            Encoder::V4l2H265 => &["video/x-raw,format=NV12", "!", "v4l2h265enc"],
            Encoder::V4l2Vp8 => &["video/x-raw,format=NV12", "!", "v4l2vp8enc"],
            Encoder::V4l2Mpeg4 => &["video/x-raw,format=NV12", "!", "v4l2mpeg4enc"],
            Encoder::X264 => &[
                "video/x-raw,format=I420",
                "!",
                "x264enc",
                "tune=zerolatency",
                "speed-preset=ultrafast",
            ],
            Encoder::OpenH264 => &["video/x-raw,format=I420", "!", "openh264enc"],
        }
    }

    /// Optional bitstream parser placed between the video encoder and muxer.
    fn parser(self) -> Option<&'static str> {
        match self {
            Encoder::V4l2H264 | Encoder::X264 | Encoder::OpenH264 => Some("h264parse"),
            Encoder::V4l2H265 => Some("h265parse"),
            Encoder::V4l2Vp8 => None,
            Encoder::V4l2Mpeg4 => Some("mpeg4videoparse"),
        }
    }

    /// Muxer element and its default properties for this encoder.
    fn muxer_args(self) -> &'static [&'static str] {
        match self {
            Encoder::V4l2Vp8 => &["matroskamux"],
            _ => &["mp4mux", "fragment-duration=1000"],
        }
    }

    fn uses_matroska(self) -> bool {
        matches!(self, Encoder::V4l2Vp8)
    }
}

/// Detected GStreamer audio capture source, encoder, and parser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AudioPipeline {
    source: &'static str,
    encoder: &'static str,
    parser: &'static str,
}

impl AudioPipeline {
    fn detect(video_encoder: Encoder) -> Option<Self> {
        if !has_binary("gst-launch-1.0") {
            return None;
        }
        let source = ["pipewiresrc", "pulsesrc"]
            .into_iter()
            .find(|element| has_gst_element(element))?;
        let candidates: &[(&str, &str)] = if video_encoder.uses_matroska() {
            &[
                ("opusenc", "opusparse"),
                ("voaacenc", "aacparse"),
                ("avenc_aac", "aacparse"),
            ]
        } else {
            &[
                ("voaacenc", "aacparse"),
                ("avenc_aac", "aacparse"),
                ("opusenc", "opusparse"),
            ]
        };
        let (encoder, parser) = candidates
            .iter()
            .copied()
            .find(|&(enc, parse)| has_gst_element(enc) && has_gst_element(parse))?;
        Some(Self {
            source,
            encoder,
            parser,
        })
    }
}

/// Returns true if GStreamer has an audio capture source and audio encoder available.
pub fn audio_available() -> bool {
    AudioPipeline::detect(Encoder::V4l2H264).is_some()
}

fn has_binary(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn has_gst_element(element: &str) -> bool {
    Command::new("gst-inspect-1.0")
        .arg(element)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

struct ActivePipeline {
    width: usize,
    height: usize,
    has_audio: bool,
    tx: SyncSender<Vec<u8>>,
    writer: JoinHandle<()>,
    child: Child,
}

/// Active video recording session. Spawns the GStreamer pipeline lazily on the
/// first preview frame so the exact frame dimensions are known.
pub struct Recorder {
    encoder: Encoder,
    audio: Option<AudioPipeline>,
    output: Option<File>,
    pipeline: Option<ActivePipeline>,
    dropped: u64,
}

impl Recorder {
    /// Prepares a new recording to `output`, selecting `preferred_encoder`
    /// (empty or `"auto"` for automatic selection) and optional microphone audio.
    pub fn start(output: File, preferred_encoder: &str, audio: bool) -> Result<Self, String> {
        let encoder = Encoder::select(preferred_encoder)?;
        let audio_pipeline = if audio {
            let detected = AudioPipeline::detect(encoder);
            if detected.is_none() {
                eprintln!("braun: audio capture requested but unavailable; recording video only");
            }
            detected
        } else {
            None
        };
        Ok(Self {
            encoder,
            audio: audio_pipeline,
            output: Some(output),
            pipeline: None,
            dropped: 0,
        })
    }

    pub fn encoder(&self) -> Encoder {
        self.encoder
    }

    pub fn has_audio(&self) -> bool {
        self.audio.is_some()
    }

    /// Submits one BGRA preview frame to the encoder. Non-blocking: drops the
    /// frame if the encoder queue is full.
    pub fn push(&mut self, bgra: &[u8], width: usize, height: usize) -> Result<(), String> {
        if self.pipeline.is_none() {
            let output = self
                .output
                .take()
                .ok_or_else(|| "recording output already consumed".to_string())?;
            self.pipeline = Some(spawn_pipeline(
                self.encoder,
                self.audio,
                output,
                width,
                height,
            )?);
        }
        let Some(pipeline) = &self.pipeline else {
            return Ok(());
        };
        if width != pipeline.width || height != pipeline.height {
            return Ok(());
        }
        match pipeline.tx.try_send(bgra.to_vec()) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.dropped += 1;
                Ok(())
            }
            Err(TrySendError::Disconnected(_)) => Err("video encoder stopped unexpectedly".into()),
        }
    }

    /// Closes the encoder input, flushes the container, and waits for
    /// `gst-launch-1.0` to exit.
    pub fn finish(self) -> Result<(), String> {
        let Some(mut pipeline) = self.pipeline else {
            return Err("no video frames were captured".into());
        };
        if self.dropped > 0 {
            eprintln!("braun: video recording dropped {} frame(s)", self.dropped);
        }
        // Closing the channel lets the writer thread close gst-launch's stdin,
        // which sends EOS through fdsrc.
        drop(pipeline.tx);
        let _ = pipeline.writer.join();
        // When a live audio source is attached, closing fdsrc alone does not
        // send EOS to the audio branch; SIGINT triggers gst-launch-1.0 -e to
        // send EOS to every source and flush the muxer cleanly.
        if pipeline.has_audio {
            // SAFETY: sends SIGINT to the child gst-launch-1.0 process we spawned.
            unsafe {
                libc::kill(pipeline.child.id() as libc::pid_t, libc::SIGINT);
            }
        }
        let status = pipeline
            .child
            .wait()
            .map_err(|error| format!("waiting for video encoder: {error}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("video encoder exited with {status}"))
        }
    }
}

fn spawn_pipeline(
    encoder: Encoder,
    audio: Option<AudioPipeline>,
    output: File,
    width: usize,
    height: usize,
) -> Result<ActivePipeline, String> {
    let mut args: Vec<String> = vec!["-q".into(), "-e".into()];

    if let Some(audio) = audio {
        // Muxer branch
        let muxer = encoder.muxer_args();
        args.push(muxer[0].to_string());
        args.push("name=mux".into());
        args.extend(muxer[1..].iter().map(|s| (*s).to_string()));
        args.extend(["!", "fdsink", "fd=1"].into_iter().map(String::from));

        // Video branch
        args.extend([
            "fdsrc".into(),
            "fd=0".into(),
            "!".into(),
            "rawvideoparse".into(),
            "format=bgra".into(),
            format!("width={width}"),
            format!("height={height}"),
            "framerate=30/1".into(),
            "!".into(),
            "videoconvert".into(),
            "!".into(),
        ]);
        args.extend(encoder.pipeline_args().iter().map(|s| (*s).to_string()));
        if let Some(parser) = encoder.parser() {
            args.push("!".into());
            args.push(parser.to_string());
        }
        args.extend(["!", "queue", "!", "mux."].into_iter().map(String::from));

        // Audio branch
        args.extend(
            [
                audio.source,
                "!",
                "audioconvert",
                "!",
                "audioresample",
                "!",
                audio.encoder,
                "!",
                audio.parser,
                "!",
                "queue",
                "!",
                "mux.",
            ]
            .into_iter()
            .map(String::from),
        );
    } else {
        args.extend([
            "fdsrc".into(),
            "fd=0".into(),
            "!".into(),
            "rawvideoparse".into(),
            "format=bgra".into(),
            format!("width={width}"),
            format!("height={height}"),
            "framerate=30/1".into(),
            "!".into(),
            "videoconvert".into(),
            "!".into(),
        ]);
        args.extend(encoder.pipeline_args().iter().map(|s| (*s).to_string()));
        if let Some(parser) = encoder.parser() {
            args.push("!".into());
            args.push(parser.to_string());
        }
        args.push("!".into());
        args.extend(encoder.muxer_args().iter().map(|s| (*s).to_string()));
        args.extend(["!", "fdsink", "fd=1"].into_iter().map(String::from));
    }

    let mut child = Command::new("gst-launch-1.0")
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::from(output))
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|error| format!("starting gst-launch-1.0: {error}"))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "gst-launch-1.0 stdin unavailable".to_string())?;
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(QUEUE_DEPTH);
    let writer = std::thread::Builder::new()
        .name("braun-video".into())
        .spawn(move || {
            for frame in rx {
                if stdin.write_all(&frame).is_err() {
                    break;
                }
            }
            let _ = stdin.flush();
        })
        .map_err(|error| format!("starting video writer thread: {error}"))?;

    Ok(ActivePipeline {
        width,
        height,
        has_audio: audio.is_some(),
        tx,
        writer,
        child,
    })
}
