use jni::{
    JavaVM,
    objects::{GlobalRef, JObject, JValue},
};

pub(super) struct Bridge {
    vm: JavaVM,
    java: GlobalRef,
}

impl Bridge {
    pub(super) fn attach(app: &slint::android::AndroidApp) -> jni::errors::Result<Self> {
        // AndroidApp owns the VM and Activity references throughout attachment.
        let vm = unsafe { JavaVM::from_raw(app.vm_as_ptr().cast()) }?;
        let raw: jni::sys::jobject = app.activity_as_ptr().cast();
        let activity = unsafe { &*std::ptr::from_ref(&raw).cast::<JObject<'_>>() };
        let java = {
            let mut env = vm.attach_current_thread()?;
            let result = env.with_local_frame(8, |env| {
                let loader = env
                    .call_method(activity, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
                    .l()?;
                let name = env.new_string("org.mestor.probe.MessageNotifications")?;
                let class = env
                    .call_method(
                        loader,
                        "loadClass",
                        "(Ljava/lang/String;)Ljava/lang/Class;",
                        &[JValue::Object(name.as_ref())],
                    )?
                    .l()?;
                let bridge = env.new_object(
                    jni::objects::JClass::from(class),
                    "(Landroid/app/Activity;)V",
                    &[JValue::Object(activity)],
                )?;
                env.new_global_ref(bridge)
            });
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            result?
        };
        Ok(Self { vm, java })
    }

    pub(super) fn settings(&self) -> bool {
        self.call("settings", "()V").is_ok()
    }

    pub(super) fn post(&self) -> bool {
        self.call("post", "()Z").unwrap_or(false)
    }

    fn call(&self, method: &str, signature: &str) -> jni::errors::Result<bool> {
        let mut env = self.vm.attach_current_thread()?;
        let result = env
            .call_method(self.java.as_obj(), method, signature, &[])
            .and_then(|value| {
                if signature.ends_with('Z') {
                    value.z()
                } else {
                    Ok(true)
                }
            });
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
        result
    }
}
