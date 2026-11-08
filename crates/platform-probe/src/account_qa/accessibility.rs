use super::AccountWindow;
use crate::network_qa::lifecycle::Control;
use jni::{
    JNIEnv, JavaVM, NativeMethod,
    objects::{GlobalRef, JClass, JObject, JString, JValue},
    sys::{jboolean, jint, jlong},
};
use serde::Serialize;
use slint::{
    ComponentHandle, Timer, TimerMode,
    private_unstable_api::re_exports::{
        AccessibilityAction, AccessibleRole, AccessibleStringProperty as Property, Flickable,
        FocusReason, ItemRc, ItemWeak, LogicalLength, SupportedAccessibilityAction as Actions,
        TextInput, WindowInner,
    },
};
use std::{
    cell::RefCell,
    io,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};
use zeroize::Zeroizing;

const CLASS: &str = "org.mestor.probe.AccountAccessibility";
const MAX_NODES: usize = 128;
const CLICK: jint = 16;
const FOCUS: jint = 1;
const SET_TEXT: jint = 2_097_152;
const SCROLL_FORWARD: jint = 4096;
const SCROLL_BACKWARD: jint = 8192;

static NEXT_BRIDGE: AtomicU64 = AtomicU64::new(1);
static ACTION_PENDING: AtomicBool = AtomicBool::new(false);
thread_local! {
    static ACTIVE: RefCell<Option<Tree>> = const { RefCell::new(None) };
}

pub struct Bridge {
    _timer: Timer,
    vm: JavaVM,
    java: GlobalRef,
}

impl Drop for Bridge {
    fn drop(&mut self) {
        ACTIVE.take();
        let _ = call(&self.vm, &self.java, "detach", "()V", &[]);
    }
}

pub fn attach(
    app: &slint::android::AndroidApp,
    window: &AccountWindow,
    control: Control,
) -> io::Result<Bridge> {
    let token = NEXT_BRIDGE.fetch_add(1, Ordering::Relaxed);
    // AndroidApp owns the VM and Activity references for this call.
    let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }.map_err(jni_error)?;
    let raw: jni::sys::jobject = app.activity_as_ptr().cast();
    let activity = unsafe { &*std::ptr::from_ref(&raw).cast::<JObject<'_>>() };
    let java = {
        let mut env = vm.attach_current_thread().map_err(jni_error)?;
        let result = env.with_local_frame(12, |env| {
            let loader = env
                .call_method(activity, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
                .l()?;
            let name = env.new_string(CLASS)?;
            let class = JClass::from(
                env.call_method(
                    loader,
                    "loadClass",
                    "(Ljava/lang/String;)Ljava/lang/Class;",
                    &[JValue::Object(&name)],
                )?
                .l()?,
            );
            // NativeActivity loads the shared library outside Java's class
            // loader. Bind the method explicitly to the activity's class.
            env.register_native_methods(
                &class,
                &[NativeMethod {
                    name: "dispatch".into(),
                    sig: "(JIILjava/lang/String;)Z".into(),
                    fn_ptr: dispatch as *mut std::ffi::c_void,
                }],
            )?;
            let object = env.new_object(
                class,
                "(Landroid/app/Activity;J)V",
                &[JValue::Object(activity), JValue::Long(token as jlong)],
            )?;
            env.new_global_ref(object)
        });
        clear_exception(&mut env);
        result.map_err(jni_error)?
    };
    ACTIVE.replace(Some(Tree {
        window: window.as_weak(),
        control,
        token,
        entries: Vec::new(),
        scroll: None,
        next_id: 0,
    }));
    let timer = Timer::default();
    let thread_vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }.map_err(jni_error)?;
    let thread_java = java.clone();
    let mut published = String::new();
    timer.start(TimerMode::Repeated, Duration::from_millis(125), move || {
        // Read the Slint tree only on its event loop. Java receives an immutable,
        // redacted snapshot and can answer TalkBack on the Android main thread.
        let enabled = call(&thread_vm, &thread_java, "enabled", "()Z", &[]).unwrap_or(false);
        if !enabled {
            published.clear();
            return;
        }
        let update = ACTIVE.with_borrow_mut(|state| state.as_mut().map(Tree::snapshot));
        let Some(update) = update else { return };
        let Ok(encoded) = serde_json::to_string(&update) else {
            return;
        };
        if encoded == published {
            return;
        }
        if let Ok(mut env) = thread_vm.attach_current_thread() {
            let result = env.with_local_frame(4, |env| -> jni::errors::Result<()> {
                let snapshot = env.new_string(&encoded)?;
                env.call_method(
                    thread_java.as_obj(),
                    "publish",
                    "(Ljava/lang/String;)V",
                    &[JValue::Object(&snapshot)],
                )?;
                Ok(())
            });
            clear_exception(&mut env);
            if result.is_ok() {
                published = encoded;
            }
        }
    });
    Ok(Bridge {
        _timer: timer,
        vm,
        java,
    })
}

fn jni_error(_: jni::errors::Error) -> io::Error {
    io::Error::other("Android account accessibility setup failed")
}

fn clear_exception(env: &mut JNIEnv<'_>) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

fn call(
    vm: &JavaVM,
    object: &GlobalRef,
    method: &str,
    signature: &str,
    args: &[JValue<'_, '_>],
) -> jni::errors::Result<bool> {
    let mut env = vm.attach_current_thread()?;
    let result = env
        .call_method(object.as_obj(), method, signature, args)
        .and_then(|result| {
            if signature.ends_with('Z') {
                result.z()
            } else {
                Ok(false)
            }
        });
    clear_exception(&mut env);
    result
}

#[derive(Clone, Copy, Serialize)]
struct Bounds {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

impl Bounds {
    fn new(item: &ItemRc, scale: f32) -> Self {
        let geometry = item.geometry();
        let origin = item.map_to_window(geometry.origin);
        Self {
            left: (origin.x * scale).floor() as i32,
            top: (origin.y * scale).floor() as i32,
            right: ((origin.x + geometry.size.width) * scale).ceil() as i32,
            bottom: ((origin.y + geometry.size.height) * scale).ceil() as i32,
        }
    }

    fn intersection(self, other: Self) -> Option<Self> {
        let result = Self {
            left: self.left.max(other.left),
            top: self.top.max(other.top),
            right: self.right.min(other.right),
            bottom: self.bottom.min(other.bottom),
        };
        (result.left < result.right && result.top < result.bottom).then_some(result)
    }
}

#[derive(Serialize)]
struct Node {
    id: jint,
    bounds: Bounds,
    class_name: &'static str,
    label: String,
    value: String,
    secret: bool,
    editable: bool,
    enabled: bool,
    clickable: bool,
    checked: Option<bool>,
    focused: bool,
    live: bool,
}

#[derive(Default, Serialize)]
struct Snapshot {
    nodes: Vec<Node>,
    forward: bool,
    backward: bool,
}

struct Tree {
    window: slint::Weak<AccountWindow>,
    control: Control,
    token: u64,
    entries: Vec<(jint, ItemWeak)>,
    scroll: Option<ItemWeak>,
    next_id: jint,
}

impl Tree {
    fn snapshot(&mut self) -> Snapshot {
        let mut snapshot = Snapshot::default();
        let previous = std::mem::take(&mut self.entries);
        self.scroll = None;
        if !self.control.current().active() {
            return snapshot;
        }
        let Some(window) = self.window.upgrade() else {
            return snapshot;
        };
        let inner = WindowInner::from_pub(window.window());
        let Some(component) = inner.try_component() else {
            return snapshot;
        };
        let root = ItemRc::new_root(component);
        let scale = window.window().scale_factor();
        let size = window.window().size();
        let screen = Bounds {
            left: 0,
            top: 0,
            right: size.width as i32,
            bottom: size.height as i32,
        };
        walk(root, screen, scale, &mut |item, bounds| {
            if self.scroll.is_none()
                && let Some(scroll) = item.downcast::<Flickable>()
            {
                let scroll = scroll.as_pin_ref();
                let (offset, limit) = scroll_range(item, scroll);
                snapshot.forward = offset > limit + 1.0;
                snapshot.backward = offset < -1.0;
                self.scroll = Some(item.downgrade());
            }
            if snapshot.nodes.len() >= MAX_NODES || !item.is_accessible() {
                return true;
            }
            let Some(mut node) = describe(item, bounds) else {
                return true;
            };
            let previous_id = previous
                .iter()
                .find(|(_, old)| old.upgrade().as_ref() == Some(item));
            node.id = match previous_id {
                Some((id, _)) => *id,
                None => {
                    let Some(id) = self.next_id.checked_add(1) else {
                        return false;
                    };
                    self.next_id = id;
                    id
                }
            };
            self.entries.push((node.id, item.downgrade()));
            snapshot.nodes.push(node);
            // A widget owns its descendants' semantics, including its drawn
            // label and the internal input belonging to an editable field.
            false
        });
        snapshot
    }

    fn action(&mut self, token: u64, id: jint, action: jint, value: Option<Zeroizing<String>>) {
        if self.token != token || !self.control.current().active() {
            return;
        }
        // Refresh membership and visibility before handling a queued action.
        let snapshot = self.snapshot();
        let Some(window) = self.window.upgrade() else {
            return;
        };
        if id == -1 {
            if let Some(scroll) = self.scroll.as_ref().and_then(ItemWeak::upgrade)
                && let Some(flickable) = scroll.downcast::<Flickable>()
            {
                let item = flickable.as_pin_ref();
                let (offset, limit) = scroll_range(&scroll, item);
                let page = scroll.geometry().size.height * 0.8;
                let next = match action {
                    SCROLL_FORWARD if snapshot.forward => (offset - page).max(limit),
                    SCROLL_BACKWARD if snapshot.backward => (offset + page).min(0.0),
                    _ => return,
                };
                item.content_y.set(LogicalLength::new(next));
            }
            return;
        }
        let Some(node) = snapshot
            .nodes
            .iter()
            .find(|node| node.id == id && node.enabled)
        else {
            return;
        };
        let Some(item) = self
            .entries
            .iter()
            .find(|(key, _)| *key == id)
            .and_then(|(_, item)| item.upgrade())
        else {
            return;
        };
        match action {
            CLICK if node.clickable => item.accessible_action(&AccessibilityAction::Default),
            FOCUS | CLICK if node.editable => {
                if let Some(input) = text_input(&item) {
                    WindowInner::from_pub(window.window()).set_focus_item(
                        &input,
                        true,
                        FocusReason::Programmatic,
                    );
                }
            }
            SET_TEXT
                if node.editable
                    && item
                        .supported_accessibility_actions()
                        .contains(Actions::SetValue) =>
            {
                if let Some(value) = value {
                    item.accessible_action(&AccessibilityAction::SetValue(value.as_str().into()));
                }
            }
            _ => {}
        }
    }
}

fn walk(item: ItemRc, clip: Bounds, scale: f32, visit: &mut impl FnMut(&ItemRc, Bounds) -> bool) {
    let bounds = Bounds::new(&item, scale);
    let visible = clip.intersection(bounds);
    if visible.is_some_and(|bounds| !visit(&item, bounds)) {
        return;
    }
    if item.borrow().as_ref().clips_children() {
        let Some(clip) = visible else { return };
        walk_children(&item, clip, scale, visit);
    } else {
        walk_children(&item, clip, scale, visit);
    }
}

fn walk_children(
    item: &ItemRc,
    clip: Bounds,
    scale: f32,
    visit: &mut impl FnMut(&ItemRc, Bounds) -> bool,
) {
    let mut child = item.first_child();
    while let Some(current) = child {
        child = current.next_sibling();
        walk(current, clip, scale, visit);
    }
}

fn scroll_range(item: &ItemRc, scroll: std::pin::Pin<&Flickable>) -> (f32, f32) {
    (
        Flickable::FIELD_OFFSETS
            .content_y()
            .apply_pin(scroll)
            .get()
            .get(),
        (item.geometry().size.height
            - Flickable::FIELD_OFFSETS
                .content_height()
                .apply_pin(scroll)
                .get()
                .get())
        .min(0.0),
    )
}

fn property(item: &ItemRc, property: Property) -> String {
    item.accessible_string_property(property)
        .map_or_else(String::new, |text| text.chars().take(2048).collect())
}

fn text_input(item: &ItemRc) -> Option<ItemRc> {
    if item.downcast::<TextInput>().is_some() {
        return Some(item.clone());
    }
    let mut child = item.first_child();
    while let Some(current) = child {
        child = current.next_sibling();
        if let Some(input) = text_input(&current) {
            return Some(input);
        }
    }
    None
}

fn describe(item: &ItemRc, bounds: Bounds) -> Option<Node> {
    let role = item.accessible_role();
    let class_name = match role {
        AccessibleRole::Button => "android.widget.Button",
        AccessibleRole::Checkbox => "android.widget.CheckBox",
        AccessibleRole::TextInput => "android.widget.EditText",
        AccessibleRole::Text => "android.widget.TextView",
        AccessibleRole::Image => "android.widget.ImageView",
        _ => return None,
    };
    let label = property(item, Property::Label);
    if label.is_empty() {
        return None;
    }
    let input = (role == AccessibleRole::TextInput)
        .then(|| text_input(item))
        .flatten();
    let input = input.as_ref().and_then(ItemRc::downcast::<TextInput>);
    let secret = property(item, Property::Id) == "account-secret"
        || input
            .as_ref()
            .is_some_and(|input| input.as_pin_ref().is_password());
    Some(Node {
        id: 0,
        bounds,
        class_name,
        label,
        value: if secret || role != AccessibleRole::TextInput {
            String::new()
        } else {
            property(item, Property::Value)
        },
        secret,
        editable: role == AccessibleRole::TextInput && property(item, Property::ReadOnly) != "true",
        enabled: property(item, Property::Enabled) != "false",
        clickable: item
            .supported_accessibility_actions()
            .contains(Actions::Default),
        checked: (role == AccessibleRole::Checkbox)
            .then(|| property(item, Property::Checked) == "true"),
        focused: input.is_some_and(|input| {
            TextInput::FIELD_OFFSETS
                .has_focus()
                .apply_pin(input.as_pin_ref())
                .get()
        }),
        live: property(item, Property::LiveRegion) == "polite",
    })
}

struct PendingAction;

impl Drop for PendingAction {
    fn drop(&mut self) {
        ACTION_PENDING.store(false, Ordering::Release);
    }
}

extern "system" fn dispatch(
    mut env: JNIEnv<'_>,
    _: JClass<'_>,
    token: jlong,
    id: jint,
    action: jint,
    value: JString<'_>,
) -> jboolean {
    if ACTION_PENDING.swap(true, Ordering::Acquire) {
        return 0;
    }
    let pending = PendingAction;
    let value = if value.is_null() {
        None
    } else {
        let Ok(text) = env.get_string(&value) else {
            clear_exception(&mut env);
            return 0;
        };
        let text = Zeroizing::new(String::from(text));
        if text.len() > 4096 {
            return 0;
        }
        Some(text)
    };
    slint::invoke_from_event_loop(move || {
        let _pending = pending;
        ACTIVE.with_borrow_mut(|tree| {
            if let Some(tree) = tree.as_mut() {
                tree.action(token as u64, id, action, value);
            }
        });
    })
    .is_ok()
    .into()
}
