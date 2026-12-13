// Inserted only into the temporary Hyper dispatch module by dispatch.py.
struct WakeProbe {
    original: std::task::Waker,
    receiver: tokio::task::Id,
}

impl std::task::Wake for WakeProbe {
    fn wake(self: std::sync::Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &std::sync::Arc<Self>) {
        if let Some(sender) = tokio::task::try_id() {
            eprintln!("wake {:?} {:?}", sender, self.receiver);
        } else {
            eprintln!("wake outside {:?}", self.receiver);
        }
        self.original.wake_by_ref();
    }
}
