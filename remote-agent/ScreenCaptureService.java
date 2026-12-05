import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.util.Base64;
import java.util.Iterator;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.CRC32;

/**
 * Captures and JPEG-encodes screen frames ONLY while an explicitly approved session is ACTIVE.
 *
 * Resource & safety guarantees:
 * - Never writes screenshots to disk.
 * - Never captures when idle, disconnected, or without an active session.
 * - Supports multiple monitors and handles headless/unavailable displays safely.
 * - Uses a bounded single-slot AtomicReference to drop stale frames under slow networks
 *   without blocking or accumulating unbounded memory.
 * - Skips duplicate unchanged frames (with periodic keyframe refresh).
 */
public class ScreenCaptureService {
    public interface FrameConsumer {
        void onFrameReady(String sessionId, int monitorIndex, int monitorCount,
                          int width, int height, long seq, String base64Jpeg);
        void onStreamStatus(String sessionId, String status, int monitorCount);
        void onStreamError(String sessionId, String errorMessage);
    }

    public static final int DEFAULT_MAX_WIDTH = 1280;
    public static final int DEFAULT_MAX_HEIGHT = 720;
    public static final float DEFAULT_JPEG_QUALITY = 0.55f;
    public static final int DEFAULT_MAX_FPS = 8;

    public static final class EncodedFrame {
        final String sessionId;
        final int monitorIndex;
        final int monitorCount;
        final int width;
        final int height;
        final long seq;
        final String base64Jpeg;

        EncodedFrame(String sessionId, int monitorIndex, int monitorCount,
                     int width, int height, long seq, String base64Jpeg) {
            this.sessionId = sessionId;
            this.monitorIndex = monitorIndex;
            this.monitorCount = monitorCount;
            this.width = width;
            this.height = height;
            this.seq = seq;
            this.base64Jpeg = base64Jpeg;
        }
    }

    private final FrameConsumer consumer;
    private final AtomicBoolean active = new AtomicBoolean(false);
    private final AtomicReference<String> activeSessionId = new AtomicReference<>(null);
    private final AtomicReference<EncodedFrame> latestPendingFrame = new AtomicReference<>(null);
    private final AtomicLong sequence = new AtomicLong(0);

    private volatile int monitorIndex = 0;
    private volatile int maxFps = DEFAULT_MAX_FPS;
    private volatile float jpegQuality = DEFAULT_JPEG_QUALITY;
    private volatile int maxWidth = DEFAULT_MAX_WIDTH;
    private volatile int maxHeight = DEFAULT_MAX_HEIGHT;

    private Thread captureThread;
    private Thread senderThread;

    public ScreenCaptureService(FrameConsumer consumer) {
        this.consumer = consumer;
    }

    public boolean isStreaming() {
        return active.get() && activeSessionId.get() != null;
    }

    public String getActiveSessionId() {
        return activeSessionId.get();
    }

    public static int getMonitorCount() {
        if (GraphicsEnvironment.isHeadless()) return 0;
        try {
            return GraphicsEnvironment.getLocalGraphicsEnvironment().getScreenDevices().length;
        } catch (Throwable t) {
            return 0;
        }
    }

    public synchronized void startStreaming(String sessionId, int monitorIndex, int maxFps, float quality) {
        stopStreaming();
        if (sessionId == null || sessionId.isBlank()) {
            return;
        }
        if (GraphicsEnvironment.isHeadless()) {
            consumer.onStreamError(sessionId, "Headless environment: no display available");
            return;
        }

        GraphicsDevice[] devices;
        try {
            devices = GraphicsEnvironment.getLocalGraphicsEnvironment().getScreenDevices();
        } catch (Throwable t) {
            consumer.onStreamError(sessionId, "Display enumeration unavailable: " + t.getMessage());
            return;
        }
        if (devices == null || devices.length == 0) {
            consumer.onStreamError(sessionId, "No display monitors detected");
            return;
        }

        this.monitorIndex = (monitorIndex >= 0 && monitorIndex < devices.length) ? monitorIndex : 0;
        this.maxFps = Math.max(1, Math.min(maxFps, 15));
        this.jpegQuality = Math.max(0.2f, Math.min(quality, 0.9f));
        this.activeSessionId.set(sessionId);
        this.latestPendingFrame.set(null);
        this.active.set(true);

        final int monitorCount = devices.length;
        consumer.onStreamStatus(sessionId, "STREAMING", monitorCount);

        senderThread = new Thread(() -> runSenderLoop(sessionId), "ScreenSender-" + sessionId);
        senderThread.setDaemon(true);
        senderThread.start();

        captureThread = new Thread(() -> runCaptureLoop(sessionId, devices[this.monitorIndex], monitorCount),
                "ScreenCapture-" + sessionId);
        captureThread.setDaemon(true);
        captureThread.start();
    }

    public synchronized void stopStreaming() {
        String prevSession = activeSessionId.getAndSet(null);
        active.set(false);
        latestPendingFrame.set(null);
        if (captureThread != null) captureThread.interrupt();
        if (senderThread != null) senderThread.interrupt();
        captureThread = null;
        senderThread = null;
        if (prevSession != null) {
            consumer.onStreamStatus(prevSession, "STOPPED", getMonitorCount());
        }
    }

    private void runCaptureLoop(String sessionId, GraphicsDevice device, int monitorCount) {
        Robot robot;
        Rectangle bounds;
        try {
            robot = new Robot(device);
            bounds = device.getDefaultConfiguration().getBounds();
        } catch (Throwable t) {
            consumer.onStreamError(sessionId, "Screen capture initialization failed: " + t.getMessage());
            stopStreaming();
            return;
        }

        long frameIntervalMs = 1000L / maxFps;
        long lastFrameCrc = -1L;
        long lastSentAt = 0L;

        while (active.get() && sessionId.equals(activeSessionId.get())) {
            long loopStart = System.currentTimeMillis();
            try {
                BufferedImage raw = robot.createScreenCapture(bounds);
                BufferedImage scaled = scaleIfNeeded(raw, maxWidth, maxHeight);

                long crc = computeFastSampleCrc(scaled);
                boolean isKeyframeDue = (loopStart - lastSentAt) >= 3000L;
                if (crc != lastFrameCrc || isKeyframeDue) {
                    byte[] jpeg = encodeJpeg(scaled, jpegQuality);
                    String b64 = Base64.getEncoder().encodeToString(jpeg);
                    long seq = sequence.incrementAndGet();
                    // Single-slot overwrite: drops any unsent stale frame immediately
                    latestPendingFrame.set(new EncodedFrame(
                            sessionId, monitorIndex, monitorCount,
                            scaled.getWidth(), scaled.getHeight(), seq, b64));
                    lastFrameCrc = crc;
                    lastSentAt = loopStart;
                }
            } catch (Throwable t) {
                if (active.get()) {
                    consumer.onStreamError(sessionId, "Capture error: " + t.getMessage());
                }
                break;
            }

            long elapsed = System.currentTimeMillis() - loopStart;
            long sleepMs = frameIntervalMs - elapsed;
            if (sleepMs > 0) {
                try {
                    Thread.sleep(sleepMs);
                } catch (InterruptedException ie) {
                    break;
                }
            }
        }
    }

    private void runSenderLoop(String sessionId) {
        while (active.get() && sessionId.equals(activeSessionId.get())) {
            EncodedFrame frame = latestPendingFrame.getAndSet(null);
            if (frame != null) {
                consumer.onFrameReady(frame.sessionId, frame.monitorIndex, frame.monitorCount,
                        frame.width, frame.height, frame.seq, frame.base64Jpeg);
            } else {
                try {
                    Thread.sleep(15);
                } catch (InterruptedException ie) {
                    break;
                }
            }
        }
    }

    public static BufferedImage scaleIfNeeded(BufferedImage src, int maxW, int maxH) {
        int w = src.getWidth();
        int h = src.getHeight();
        if (w <= maxW && h <= maxH) {
            if (src.getType() == BufferedImage.TYPE_INT_RGB) return src;
            BufferedImage rgb = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
            Graphics2D g = rgb.createGraphics();
            g.drawImage(src, 0, 0, null);
            g.dispose();
            return rgb;
        }
        double scale = Math.min((double) maxW / w, (double) maxH / h);
        int nw = Math.max(1, (int) Math.round(w * scale));
        int nh = Math.max(1, (int) Math.round(h * scale));
        BufferedImage dst = new BufferedImage(nw, nh, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = dst.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR);
        g.drawImage(src, 0, 0, nw, nh, null);
        g.dispose();
        return dst;
    }

    public static byte[] encodeJpeg(BufferedImage img, float quality) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(32 * 1024);
        Iterator<ImageWriter> writers = ImageIO.getImageWritersByFormatName("jpeg");
        ImageWriter writer = writers.next();
        ImageWriteParam param = writer.getDefaultWriteParam();
        param.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
        param.setCompressionQuality(quality);
        try (MemoryCacheImageOutputStream mcios = new MemoryCacheImageOutputStream(baos)) {
            writer.setOutput(mcios);
            writer.write(null, new IIOImage(img, null, null), param);
        } finally {
            writer.dispose();
        }
        return baos.toByteArray();
    }

    private static long computeFastSampleCrc(BufferedImage img) {
        CRC32 crc = new CRC32();
        int w = img.getWidth();
        int h = img.getHeight();
        int stepX = Math.max(1, w / 32);
        int stepY = Math.max(1, h / 32);
        for (int y = 0; y < h; y += stepY) {
            for (int x = 0; x < w; x += stepX) {
                int rgb = img.getRGB(x, y);
                crc.update((rgb >> 16) & 0xFF);
                crc.update((rgb >> 8) & 0xFF);
                crc.update(rgb & 0xFF);
            }
        }
        return crc.getValue();
    }
}
