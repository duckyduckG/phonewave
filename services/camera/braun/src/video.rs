//! Video recording: encodes preview BGRA frames to H.264 MP4 via GStreamer
//! (`v4l2h264enc` with software fallback to `x264enc` or `openh264enc`).

use std::fs::File;
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::JoinHandle;

/// Bounded queue between the preview loop and the encoder writer thread.
/// Frames are dropped if the encoder falls behind, so the preview never stalls.
const QUEUE_DEPTH: usize = 4;

/// Selected GStreamer H.264 encoder element and its input caps/arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoder {
    V4l2H264,
    X264,
    OpenH264,
}

impl Encoder {
    /// Probes available GStreamer H.264 encoders in preference order:
    /// hardware `v4l2h264enc`, then software `x264enc`, then `openh264enc`.
    pub fn detect() -> Result<Self, String> {
        if !has_binary("gst-launch-1.0") {
            return Err("gst-launch-1.0 is not installed".into());
        }
        for (element, encoder) in [
            ("v4l2h264enc", Encoder::V4l2H264),
            ("x264enc", Encoder::X264),
            ("openh264enc", Encoder::OpenH264),
        ] {
            if has_gst_element(element) {
                return Ok(encoder);
            }
        }
        Err("no H.264 GStreamer encoder found (tried v4l2h264enc, x264enc, openh264enc)".into())
    }

    pub fn name(self) -> &'static str {
        match self {
            Encoder::V4l2H264 => "v4l2h264enc",
            Encoder::X264 => "x264enc",
            Encoder::OpenH264 => "openh264enc",
        }
    }

    /// GStreamer pipeline fragment from `videoconvert` output to `h264parse` input.
    fn pipeline_args(self) -> &'static [&'static str] {
        match self {
            Encoder::V4l2H264 => &["video/x-raw,format=NV12", "!", "v4l2h264enc"],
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
    tx: SyncSender<Vec<u8>>,
    writer: JoinHandle<()>,
    child: Child,
}

/// Active video recording session. Spawns the GStreamer pipeline lazily on the
/// first preview frame so the exact frame dimensions are known.
pub struct Recorder {
    encoder: Encoder,
    output: Option<File>,
    pipeline: Option<ActivePipeline>,
    dropped: u64,
}

impl Recorder {
    /// Prepares a new recording to `output`, verifying that a GStreamer H.264
    /// encoder is available.
    pub fn start(output: File) -> Result<Self, String> {
        let encoder = Encoder::detect()?;
        Ok(Self {
            encoder,
            output: Some(output),
            pipeline: None,
            dropped: 0,
        })
    }

    pub fn encoder(&self) -> Encoder {
        self.encoder
    }

    /// Submits one BGRA preview frame to the encoder. Non-blocking: drops the
    /// frame if the encoder queue is full.
    pub fn push(&mut self, bgra: &[u8], width: usize, height: usize) -> Result<(), String> {
        if self.pipeline.is_none() {
            let output = self
                .output
                .take()
                .ok_or_else(|| "recording output already consumed".to_string())?;
            self.pipeline = Some(spawn_pipeline(self.encoder, output, width, height)?);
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

    /// Closes the encoder input, flushes the MP4 container, and waits for
    /// `gst-launch-1.0` to exit.
    pub fn finish(self) -> Result<(), String> {
        let Some(mut pipeline) = self.pipeline else {
            return Err("no video frames were captured".into());
        };
        if self.dropped > 0 {
            eprintln!("braun: video recording dropped {} frame(s)", self.dropped);
        }
        // Closing the channel lets the writer thread close gst-launch's stdin,
        // which sends EOS through fdsrc -> mp4mux -> fdsink.
        drop(pipeline.tx);
        let _ = pipeline.writer.join();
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
    output: File,
    width: usize,
    height: usize,
) -> Result<ActivePipeline, String> {
    let mut args: Vec<String> = vec![
        "-q".into(),
        "-e".into(),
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
    ];
    args.extend(encoder.pipeline_args().iter().map(|s| (*s).to_string()));
    args.extend(
        [
            "!",
            "h264parse",
            "!",
            "mp4mux",
            "fragment-duration=1000",
            "!",
            "fdsink",
            "fd=1",
        ]
        .into_iter()
        .map(String::from),
    );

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
        tx,
        writer,
        child,
    })
}
