import java.awt.*;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Bounded OS-level mouse and keyboard executor using java.awt.Robot.
 *
 * Security & safety guarantees:
 * - Never executes processes, shells, scripts, or reflection.
 * - Executes ONLY when controlActive is true and sessionId matches approvedControlSessionId.
 * - Validates normalized coordinates [0.0, 1.0] against actual monitor bounds.
 * - Enforces a strict whitelist of supported KeyEvent codes.
 * - Tracks all pressed keys and releases them immediately on stop/disconnect/revocation.
 */
public class RemoteInputController {
    public static final Set<Integer> ALLOWED_KEY_CODES;

    static {
        Set<Integer> keys = new HashSet<>();
        for (int k = KeyEvent.VK_A; k <= KeyEvent.VK_Z; k++) keys.add(k);
        for (int k = KeyEvent.VK_0; k <= KeyEvent.VK_9; k++) keys.add(k);
        for (int k = KeyEvent.VK_F1; k <= KeyEvent.VK_F12; k++) keys.add(k);
        Collections.addAll(keys,
                KeyEvent.VK_SPACE, KeyEvent.VK_ENTER, KeyEvent.VK_BACK_SPACE, KeyEvent.VK_TAB,
                KeyEvent.VK_ESCAPE, KeyEvent.VK_DELETE, KeyEvent.VK_HOME, KeyEvent.VK_END,
                KeyEvent.VK_PAGE_UP, KeyEvent.VK_PAGE_DOWN,
                KeyEvent.VK_UP, KeyEvent.VK_DOWN, KeyEvent.VK_LEFT, KeyEvent.VK_RIGHT,
                KeyEvent.VK_SHIFT, KeyEvent.VK_CONTROL, KeyEvent.VK_ALT,
                KeyEvent.VK_COMMA, KeyEvent.VK_PERIOD, KeyEvent.VK_SLASH, KeyEvent.VK_SEMICOLON,
                KeyEvent.VK_EQUALS, KeyEvent.VK_MINUS, KeyEvent.VK_OPEN_BRACKET, KeyEvent.VK_CLOSE_BRACKET
        );
        ALLOWED_KEY_CODES = Collections.unmodifiableSet(keys);
    }

    private final AtomicBoolean controlActive = new AtomicBoolean(false);
    private final AtomicReference<String> activeSessionId = new AtomicReference<>(null);
    private final Set<Integer> pressedKeys = ConcurrentHashMap.newKeySet();
    private Robot robot;

    public boolean isControlActive() {
        return controlActive.get() && activeSessionId.get() != null;
    }

    public String getActiveSessionId() {
        return activeSessionId.get();
    }

    public synchronized void enableControl(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) return;
        this.activeSessionId.set(sessionId);
        this.controlActive.set(true);
    }

    public synchronized void disableControlAndReleaseKeys() {
        this.controlActive.set(false);
        this.activeSessionId.set(null);
        releaseAllPressedKeys();
    }

    public synchronized void releaseAllPressedKeys() {
        if (pressedKeys.isEmpty()) return;
        Robot r = getRobotOrNull();
        for (Integer kc : pressedKeys) {
            if (r != null) {
                try {
                    r.keyRelease(kc);
                } catch (Exception ignored) {}
            }
        }
        pressedKeys.clear();
    }

    public Set<Integer> getPressedKeysSnapshot() {
        return Set.copyOf(pressedKeys);
    }

    public boolean handleMouseMove(String sessionId, double normX, double normY, int monitorIndex) {
        if (!isAuthorizedFor(sessionId) || !isValidNorm(normX) || !isValidNorm(normY)) return false;
        Robot r = getRobotOrNull();
        Rectangle bounds = getMonitorBounds(monitorIndex);
        if (r == null || bounds == null) return false;
        int px = mapCoord(bounds.x, bounds.width, normX);
        int py = mapCoord(bounds.y, bounds.height, normY);
        r.mouseMove(px, py);
        return true;
    }

    public boolean handleMouseClick(String sessionId, double normX, double normY, String button, int monitorIndex) {
        if (!isAuthorizedFor(sessionId) || !isValidNorm(normX) || !isValidNorm(normY)) return false;
        Robot r = getRobotOrNull();
        Rectangle bounds = getMonitorBounds(monitorIndex);
        if (r == null || bounds == null) return false;
        int px = mapCoord(bounds.x, bounds.width, normX);
        int py = mapCoord(bounds.y, bounds.height, normY);
        r.mouseMove(px, py);

        if ("RIGHT".equalsIgnoreCase(button)) {
            r.mousePress(InputEvent.BUTTON3_DOWN_MASK);
            r.mouseRelease(InputEvent.BUTTON3_DOWN_MASK);
        } else if ("DOUBLE_LEFT".equalsIgnoreCase(button)) {
            r.mousePress(InputEvent.BUTTON1_DOWN_MASK);
            r.mouseRelease(InputEvent.BUTTON1_DOWN_MASK);
            r.mousePress(InputEvent.BUTTON1_DOWN_MASK);
            r.mouseRelease(InputEvent.BUTTON1_DOWN_MASK);
        } else if ("LEFT".equalsIgnoreCase(button)) {
            r.mousePress(InputEvent.BUTTON1_DOWN_MASK);
            r.mouseRelease(InputEvent.BUTTON1_DOWN_MASK);
        } else {
            return false;
        }
        return true;
    }

    public boolean handleMouseScroll(String sessionId, double normX, double normY, int wheelAmount, int monitorIndex) {
        if (!isAuthorizedFor(sessionId) || !isValidNorm(normX) || !isValidNorm(normY)) return false;
        if (wheelAmount < -20 || wheelAmount > 20) return false;
        Robot r = getRobotOrNull();
        Rectangle bounds = getMonitorBounds(monitorIndex);
        if (r == null || bounds == null) return false;
        r.mouseMove(mapCoord(bounds.x, bounds.width, normX), mapCoord(bounds.y, bounds.height, normY));
        r.mouseWheel(wheelAmount);
        return true;
    }

    public boolean handleKeyDown(String sessionId, int keyCode) {
        if (!isAuthorizedFor(sessionId) || !ALLOWED_KEY_CODES.contains(keyCode)) return false;
        Robot r = getRobotOrNull();
        if (r == null) return false;
        pressedKeys.add(keyCode);
        r.keyPress(keyCode);
        return true;
    }

    public boolean handleKeyUp(String sessionId, int keyCode) {
        if (!isAuthorizedFor(sessionId) || !ALLOWED_KEY_CODES.contains(keyCode)) return false;
        Robot r = getRobotOrNull();
        if (r == null) return false;
        pressedKeys.remove(keyCode);
        r.keyRelease(keyCode);
        return true;
    }

    public boolean handleTextInput(String sessionId, String text) {
        if (!isAuthorizedFor(sessionId) || text == null || text.isEmpty() || text.length() > 64) return false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 0x20 || c > 0x7E) return false;
        }
        Robot r = getRobotOrNull();
        if (r == null) return false;
        for (int i = 0; i < text.length(); i++) {
            typeAsciiChar(r, text.charAt(i));
        }
        return true;
    }

    private void typeAsciiChar(Robot r, char c) {
        if (c >= 'a' && c <= 'z') {
            int kc = KeyEvent.getExtendedKeyCodeForChar(c);
            r.keyPress(kc);
            r.keyRelease(kc);
        } else if (c >= 'A' && c <= 'Z') {
            int kc = KeyEvent.getExtendedKeyCodeForChar(Character.toLowerCase(c));
            r.keyPress(KeyEvent.VK_SHIFT);
            r.keyPress(kc);
            r.keyRelease(kc);
            r.keyRelease(KeyEvent.VK_SHIFT);
        } else if (c >= '0' && c <= '9') {
            int kc = KeyEvent.VK_0 + (c - '0');
            r.keyPress(kc);
            r.keyRelease(kc);
        } else if (c == ' ') {
            r.keyPress(KeyEvent.VK_SPACE);
            r.keyRelease(KeyEvent.VK_SPACE);
        } else {
            int kc = KeyEvent.getExtendedKeyCodeForChar(c);
            if (kc != KeyEvent.VK_UNDEFINED && ALLOWED_KEY_CODES.contains(kc)) {
                r.keyPress(kc);
                r.keyRelease(kc);
            }
        }
    }

    private boolean isAuthorizedFor(String sessionId) {
        return controlActive.get() && sessionId != null && sessionId.equals(activeSessionId.get());
    }

    private static boolean isValidNorm(double v) {
        return !Double.isNaN(v) && !Double.isInfinite(v) && v >= 0.0 && v <= 1.0;
    }

    private static int mapCoord(int origin, int size, double norm) {
        int clamped = (int) Math.round(norm * Math.max(0, size - 1));
        return origin + Math.max(0, Math.min(size - 1, clamped));
    }

    private synchronized Robot getRobotOrNull() {
        if (GraphicsEnvironment.isHeadless()) return null;
        if (robot == null) {
            try {
                robot = new Robot();
            } catch (Throwable t) {
                return null;
            }
        }
        return robot;
    }

    private static Rectangle getMonitorBounds(int monitorIndex) {
        if (GraphicsEnvironment.isHeadless()) return null;
        try {
            GraphicsDevice[] devs = GraphicsEnvironment.getLocalGraphicsEnvironment().getScreenDevices();
            if (devs == null || devs.length == 0) return null;
            int idx = (monitorIndex >= 0 && monitorIndex < devs.length) ? monitorIndex : 0;
            return devs[idx].getDefaultConfiguration().getBounds();
        } catch (Throwable t) {
            return null;
        }
    }
}
