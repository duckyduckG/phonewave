//! Video recording: encodes preview BGRA frames (and optional microphone
//! audio) to MP4 or Matroska via GStreamer.

use std::fs::File;
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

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
    fn pipeline_args(self, bitrate_kbps: u32) -> Vec<String> {
        let bps = (if bitrate_kbps == 0 { 4000 } else { bitrate_kbps }) as u64 * 1000;
        let v4l2_ctrl = format!("extra-controls=c,video_bitrate_mode=1,video_bitrate={bps}");
        match self {
            Encoder::V4l2H264 => vec!["video/x-raw,format=NV12".into(), "!".into(), "v4l2h264enc".into(), v4l2_ctrl],
            Encoder::V4l2H265 => vec!["video/x-raw,format=NV12".into(), "!".into(), "v4l2h265enc".into(), v4l2_ctrl],
            Encoder::V4l2Vp8 => vec!["video/x-raw,format=NV12".into(), "!".into(), "v4l2vp8enc".into(), v4l2_ctrl],
            Encoder::V4l2Mpeg4 => vec!["video/x-raw,format=NV12".into(), "!".into(), "v4l2mpeg4enc".into(), v4l2_ctrl],
            Encoder::X264 => vec![
                "video/x-raw,format=I420".into(),
                "!".into(),
                "x264enc".into(),
                "tune=zerolatency".into(),
                "speed-preset=ultrafast".into(),
                format!("bitrate={}", if bitrate_kbps == 0 { 4000 } else { bitrate_kbps }),
            ],
            Encoder::OpenH264 => vec![
                "video/x-raw,format=I420".into(),
                "!".into(),
                "openh264enc".into(),
                format!("bitrate={bps}"),
            ],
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
    tx: SyncSender<Vec<u8>>,
    writer: JoinHandle<()>,
    child: Child,
}

/// Active video recording session. Spawns the GStreamer pipeline lazily on the
/// first preview frame so the exact frame dimensions are known.
pub struct Recorder {
    encoder: Encoder,
    audio: Option<AudioPipeline>,
    audio_fd: Option<OwnedFd>,
    target_size: Option<(u32, u32)>,
    bitrate_kbps: u32,
    threads: u8,
    output: Option<File>,
    pipeline: Option<ActivePipeline>,
    dropped: u64,
}

impl Recorder {
    /// Prepares a new recording to `output`, selecting `preferred_encoder`
    /// (empty or `"auto"` for automatic selection), optional microphone audio
    /// (with an optional pre-connected PipeWire socket FD), optional target
    /// output dimensions `(width, height)`, target bitrate in kbps (`0` = 4000),
    /// and worker thread count for `videoconvert`/`videoscale` (`0` = 4).
    pub fn start(
        output: File,
        preferred_encoder: &str,
        audio: bool,
        audio_fd: Option<OwnedFd>,
        target_size: Option<(u32, u32)>,
        bitrate_kbps: u32,
        threads: u8,
    ) -> Result<Self, String> {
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
            audio_fd,
            target_size,
            bitrate_kbps: if bitrate_kbps == 0 { 4000 } else { bitrate_kbps },
            threads: if threads == 0 { 4 } else { threads },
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
                self.audio_fd.take(),
                self.target_size,
                self.bitrate_kbps,
                self.threads,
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
        // Disconnect the frame channel so the writer stops queuing new frames.
        // Signal gst-launch-1.0 -e BEFORE joining the writer thread: if the
        // encoder stalled on a full pipe buffer, writer.join() would otherwise
        // deadlock waiting for stdin.write_all() to unblock.
        drop(pipeline.tx);
        // Always signal gst-launch-1.0 -e so it initiates EOS cleanly even if
        // the video pipe buffer is full or a live audio source is attached.
        // SAFETY: sends SIGINT to the child gst-launch-1.0 process we spawned.
        unsafe {
            libc::kill(pipeline.child.id() as libc::pid_t, libc::SIGINT);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            match pipeline.child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Ok(None) => {
                    eprintln!("braun: video encoder timed out on EOS; terminating");
                    let _ = pipeline.child.kill();
                    break pipeline
                        .child
                        .wait()
                        .map_err(|error| format!("waiting for video encoder: {error}"))?;
                }
                Err(error) => return Err(format!("waiting for video encoder: {error}")),
            }
        };
        let _ = pipeline.writer.join();
        if status.success() {
            Ok(())
        } else {
            Err(format!("video encoder exited with {status}"))
        }
    }
}

/// Computes an orientation-matched, 16-aligned target size when the caller
/// requests a specific recording resolution.
fn resolved_target_size(
    width: usize,
    height: usize,
    target_size: Option<(u32, u32)>,
) -> Option<(usize, usize)> {
    let (tw, th) = target_size?;
    if tw == 0 || th == 0 {
        return None;
    }
    let (short, long) = if tw <= th {
        (tw as usize, th as usize)
    } else {
        (th as usize, tw as usize)
    };
    let (out_w, out_h) = if width >= height {
        (long, short)
    } else {
        (short, long)
    };
    let out_w = (out_w & !15).max(16);
    let out_h = (out_h & !15).max(16);
    if out_w == width && out_h == height {
        None
    } else {
        Some((out_w, out_h))
    }
}

fn spawn_pipeline(
    encoder: Encoder,
    audio: Option<AudioPipeline>,
    audio_fd: Option<OwnedFd>,
    target_size: Option<(u32, u32)>,
    bitrate_kbps: u32,
    threads: u8,
    output: File,
    width: usize,
    height: usize,
) -> Result<ActivePipeline, String> {
    let mut args: Vec<String> = vec!["-q".into(), "-e".into()];
    let scaled = resolved_target_size(width, height, target_size);
    let n_threads = format!("n-threads={}", threads.max(1));
    let pw_fd = if audio.is_some_and(|a| a.source == "pipewiresrc") {
        audio_fd.as_ref().map(|fd| fd.as_raw_fd())
    } else {
        None
    };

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
        ]);
        if let Some((tw, th)) = scaled {
            args.extend([
                "videoscale".into(),
                n_threads.clone(),
                "!".into(),
                format!("video/x-raw,width={tw},height={th}"),
                "!".into(),
            ]);
        }
        args.extend(["videoconvert".into(), n_threads.clone(), "!".into()]);
        args.extend(encoder.pipeline_args(bitrate_kbps));
        if let Some(parser) = encoder.parser() {
            args.push("!".into());
            args.push(parser.to_string());
        }
        args.extend(["!", "queue", "!", "mux."].into_iter().map(String::from));

        // Audio branch
        args.push(audio.source.to_string());
        if let Some(fd) = pw_fd {
            args.push(format!("fd={fd}"));
        }
        args.extend(
            [
                "!",
                "audio/x-raw",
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
        ]);
        if let Some((tw, th)) = scaled {
            args.extend([
                "videoscale".into(),
                n_threads.clone(),
                "!".into(),
                format!("video/x-raw,width={tw},height={th}"),
                "!".into(),
            ]);
        }
        args.extend(["videoconvert".into(), n_threads, "!".into()]);
        args.extend(encoder.pipeline_args(bitrate_kbps));
        if let Some(parser) = encoder.parser() {
            args.push("!".into());
            args.push(parser.to_string());
        }
        args.push("!".into());
        args.extend(encoder.muxer_args().iter().map(|s| (*s).to_string()));
        args.extend(["!", "fdsink", "fd=1"].into_iter().map(String::from));
    }

    let mut cmd = Command::new("gst-launch-1.0");
    cmd.args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::from(output))
        .stderr(Stdio::inherit());
    if let Some(fd) = pw_fd {
        // SAFETY: clears FD_CLOEXEC on the inherited PipeWire socket FD in the
        // child process right before exec.
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = cmd
        .spawn()
        .map_err(|error| format!("starting gst-launch-1.0: {error}"))?;
    // The child now owns a copy of the PipeWire socket FD.
    drop(audio_fd);

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "gst-launch-1.0 stdin unavailable".to_string())?;
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(QUEUE_DEPTH);
    let writer = std::thread::Builder::new()
        .name("braun-video".into())
        .spawn(move || {
            // Pace output to a constant 30 fps wall-clock cadence, repeating the
            // most recent preview frame when sensor exposure runs slower than
            // 30 fps so video duration stays locked to real-time PipeWire audio.
            const FRAME_INTERVAL: Duration = Duration::from_nanos(33_333_333);
            let Ok(mut latest) = rx.recv() else {
                return;
            };
            if stdin.write_all(&latest).is_err() {
                return;
            }
            let mut next_tick = Instant::now() + FRAME_INTERVAL;
            loop {
                let now = Instant::now();
                if now < next_tick {
                    match rx.recv_timeout(next_tick - now) {
                        Ok(frame) => {
                            latest = frame;
                            continue;
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                // Drain any newer frames queued before emitting this tick.
                let mut disconnected = false;
                loop {
                    match rx.try_recv() {
                        Ok(frame) => latest = frame,
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => {
                            disconnected = true;
                            break;
                        }
                    }
                }
                if stdin.write_all(&latest).is_err() {
                    break;
                }
                if disconnected {
                    break;
                }
                next_tick += FRAME_INTERVAL;
                let now_after = Instant::now();
                if next_tick + FRAME_INTERVAL * 4 < now_after {
                    next_tick = now_after + FRAME_INTERVAL;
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
