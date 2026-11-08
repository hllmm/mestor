package org.mestor.probe;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.graphics.Rect;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewParent;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityManager;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityNodeProvider;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static android.view.accessibility.AccessibilityNodeInfo.*;

/** Android semantics for the existing Slint account controls. */
final class AccountAccessibility {
    private final Handler main = new Handler(Looper.getMainLooper());
    private final AccessibilityManager manager;
    private final AtomicReference<String> pending = new AtomicReference<>();
    private final long token;
    private Host host;
    private volatile boolean detached;

    AccountAccessibility(Activity activity, long token) {
        this.token = token;
        manager = activity.getSystemService(AccessibilityManager.class);
        main.post(() -> {
            if (detached || activity.isDestroyed()) return;
            host = new Host(activity);
            activity.addContentView(host, new ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        });
    }

    boolean enabled() {
        return !detached && manager.isEnabled();
    }

    void publish(String json) {
        // Coalesce updates while Android's main thread is busy.
        if (pending.getAndSet(json) == null) {
            main.post(() -> {
                String latest = pending.getAndSet(null);
                if (host != null && latest != null && !detached) host.update(latest);
            });
        }
    }

    void detach() {
        detached = true;
        pending.set(null);
        main.post(() -> {
            if (host != null && host.getParent() instanceof ViewGroup) {
                ((ViewGroup) host.getParent()).removeView(host);
            }
            host = null;
        });
    }

    private static native boolean dispatch(long token, int id, int action, String value);

    private static final class Node {
        final int id;
        final Rect bounds;
        final String className, label, value;
        final boolean secret, editable, enabled, clickable, focused, live;
        final Boolean checked;

        Node(JSONObject json) throws JSONException {
            id = json.getInt("id");
            JSONObject rect = json.getJSONObject("bounds");
            bounds = new Rect(rect.getInt("left"), rect.getInt("top"),
                    rect.getInt("right"), rect.getInt("bottom"));
            className = json.getString("class_name");
            label = json.getString("label");
            secret = json.getBoolean("secret");
            value = secret ? "" : json.getString("value");
            editable = json.getBoolean("editable");
            enabled = json.getBoolean("enabled");
            clickable = json.getBoolean("clickable");
            checked = json.isNull("checked") ? null : json.getBoolean("checked");
            focused = json.getBoolean("focused");
            live = json.getBoolean("live");
        }

        boolean isInput() {
            return className.equals("android.widget.EditText");
        }

        boolean canCopy() {
            return isInput() && !editable && !secret && !value.isEmpty();
        }
    }

    private final class Host extends View {
        private static final int NONE = 0;
        private Map<Integer, Node> nodes = new LinkedHashMap<>();
        private boolean forward, backward;
        private int accessibilityFocus, hover;

        Host(Activity activity) {
            super(activity);
            setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_YES);
        }

        void update(String json) {
            Map<Integer, Node> next = new LinkedHashMap<>();
            try {
                JSONObject update = new JSONObject(json);
                JSONArray array = update.getJSONArray("nodes");
                for (int i = 0; i < array.length(); i++) {
                    Node node = new Node(array.getJSONObject(i));
                    next.put(node.id, node);
                }
                forward = update.getBoolean("forward");
                backward = update.getBoolean("backward");
            } catch (JSONException error) {
                return;
            }
            Map<Integer, Node> previous = nodes;
            nodes = next;
            if (!nodes.containsKey(accessibilityFocus)) accessibilityFocus = NONE;
            if (!nodes.containsKey(hover)) hover = NONE;
            event(AccessibilityNodeProvider.HOST_VIEW_ID, AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
                    AccessibilityEvent.CONTENT_CHANGE_TYPE_SUBTREE);
            for (Node node : nodes.values()) {
                Node old = previous.get(node.id);
                if (node.live && (old == null || !old.label.equals(node.label))) {
                    event(node.id, AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED,
                            AccessibilityEvent.CONTENT_CHANGE_TYPE_TEXT);
                }
                if (node.focused && (old == null || !old.focused)) {
                    event(node.id, AccessibilityEvent.TYPE_VIEW_FOCUSED, 0);
                }
            }
        }

        private final AccessibilityNodeProvider provider = new AccessibilityNodeProvider() {
            @Override
            public AccessibilityNodeInfo createAccessibilityNodeInfo(int id) {
                if (id == HOST_VIEW_ID) {
                    AccessibilityNodeInfo info = AccessibilityNodeInfo.obtain(Host.this);
                    onInitializeAccessibilityNodeInfo(info);
                    info.setClassName("android.widget.ScrollView");
                    info.setScrollable(forward || backward);
                    if (forward) info.addAction(AccessibilityAction.ACTION_SCROLL_FORWARD);
                    if (backward) info.addAction(AccessibilityAction.ACTION_SCROLL_BACKWARD);
                    for (int child : nodes.keySet()) info.addChild(Host.this, child);
                    return info;
                }
                Node node = nodes.get(id);
                if (node == null) return null;
                Rect bounds = new Rect();
                if (!getLocalVisibleRect(bounds) || !bounds.intersect(node.bounds)) return null;
                AccessibilityNodeInfo info = AccessibilityNodeInfo.obtain(Host.this, id);
                info.setParent(Host.this);
                info.setPackageName(getContext().getPackageName());
                info.setClassName(node.className);
                info.setBoundsInParent(bounds);
                int[] origin = new int[2];
                getLocationOnScreen(origin);
                bounds.offset(origin[0], origin[1]);
                info.setBoundsInScreen(bounds);
                info.setVisibleToUser(isShown() && getWindowVisibility() == VISIBLE);
                info.setEnabled(node.enabled);
                if (Build.VERSION.SDK_INT >= 28) info.setScreenReaderFocusable(true);
                info.setFocusable(node.editable || node.clickable);
                info.setFocused(node.focused);
                info.setAccessibilityFocused(accessibilityFocus == id);
                info.addAction(accessibilityFocus == id
                        ? AccessibilityAction.ACTION_CLEAR_ACCESSIBILITY_FOCUS
                        : AccessibilityAction.ACTION_ACCESSIBILITY_FOCUS);
                if (node.isInput()) {
                    info.setContentDescription(node.label);
                    info.setPassword(node.secret);
                    if (!node.secret) info.setText(node.value);
                    info.setEditable(node.editable);
                    if (node.enabled && node.editable) {
                        info.addAction(AccessibilityAction.ACTION_SET_TEXT);
                        info.addAction(AccessibilityAction.ACTION_FOCUS);
                    }
                    if (node.enabled && node.canCopy()) info.addAction(AccessibilityAction.ACTION_COPY);
                } else if (node.className.equals("android.widget.ImageView")) {
                    info.setContentDescription(node.label);
                } else {
                    info.setText(node.label);
                }
                if (node.live) info.setLiveRegion(ACCESSIBILITY_LIVE_REGION_POLITE);
                if (node.checked != null) {
                    info.setCheckable(true);
                    info.setChecked(node.checked);
                }
                if (node.enabled && (node.clickable || node.editable)) {
                    info.setClickable(true);
                    info.addAction(AccessibilityAction.ACTION_CLICK);
                }
                return info;
            }

            @Override
            public AccessibilityNodeInfo findFocus(int type) {
                if (type == FOCUS_ACCESSIBILITY) {
                    return createAccessibilityNodeInfo(accessibilityFocus);
                }
                for (Node node : nodes.values()) {
                    if (node.focused) return createAccessibilityNodeInfo(node.id);
                }
                return null;
            }

            @Override
            public boolean performAction(int id, int action, Bundle args) {
                if (id == HOST_VIEW_ID) {
                    if ((action == ACTION_SCROLL_FORWARD && forward)
                            || (action == ACTION_SCROLL_BACKWARD && backward)) {
                        return dispatch(token, id, action, null);
                    }
                    return Host.this.performAccessibilityAction(action, args);
                }
                Node node = nodes.get(id);
                if (node == null) return false;
                if (action == ACTION_ACCESSIBILITY_FOCUS && accessibilityFocus != id) {
                    if (accessibilityFocus != NONE) {
                        event(accessibilityFocus, AccessibilityEvent.TYPE_VIEW_ACCESSIBILITY_FOCUS_CLEARED, 0);
                    }
                    accessibilityFocus = id;
                    event(id, AccessibilityEvent.TYPE_VIEW_ACCESSIBILITY_FOCUSED, 0);
                    return true;
                }
                if (action == ACTION_CLEAR_ACCESSIBILITY_FOCUS && accessibilityFocus == id) {
                    accessibilityFocus = NONE;
                    event(id, AccessibilityEvent.TYPE_VIEW_ACCESSIBILITY_FOCUS_CLEARED, 0);
                    return true;
                }
                if (!node.enabled) return false;
                if (action == ACTION_SET_TEXT && node.editable && args != null) {
                    CharSequence text = args.getCharSequence(ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE);
                    if (text != null && text.length() > 2048) return false;
                    return dispatch(token, id, action, text == null ? "" : text.toString());
                }
                if (action == ACTION_COPY && node.canCopy()) {
                    ClipboardManager clipboard = getContext().getSystemService(ClipboardManager.class);
                    clipboard.setPrimaryClip(ClipData.newPlainText(node.label, node.value));
                    return true;
                }
                if ((action == ACTION_CLICK && (node.clickable || node.editable))
                        || (action == ACTION_FOCUS && node.editable)) {
                    return dispatch(token, id, action, null);
                }
                return false;
            }
        };

        @Override
        public AccessibilityNodeProvider getAccessibilityNodeProvider() {
            return provider;
        }

        @Override
        public boolean dispatchHoverEvent(MotionEvent motion) {
            if (!manager.isTouchExplorationEnabled()) return super.dispatchHoverEvent(motion);
            int hit = NONE;
            if (motion.getActionMasked() != MotionEvent.ACTION_HOVER_EXIT) {
                for (Node node : nodes.values()) {
                    if (node.bounds.contains((int) motion.getX(), (int) motion.getY())) hit = node.id;
                }
            }
            int previous = hover;
            if (hit != previous) {
                hover = hit;
                if (hit != NONE) event(hit, AccessibilityEvent.TYPE_VIEW_HOVER_ENTER, 0);
                if (previous != NONE) event(previous, AccessibilityEvent.TYPE_VIEW_HOVER_EXIT, 0);
            }
            return hit != NONE || previous != NONE;
        }

        private void event(int id, int type, int change) {
            ViewParent parent = getParent();
            if (parent == null || !manager.isEnabled()) return;
            AccessibilityEvent event = AccessibilityEvent.obtain(type);
            event.setPackageName(getContext().getPackageName());
            event.setSource(this, id);
            event.setContentChangeTypes(change);
            Node node = nodes.get(id);
            if (node != null) {
                event.setClassName(node.className);
                event.setEnabled(node.enabled);
                event.setPassword(node.secret);
            }
            parent.requestSendAccessibilityEvent(this, event);
        }
    }
}
