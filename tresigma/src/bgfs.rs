//! SD writes on a second thread. One FAT file operation costs 0.1-1.7 s on the console (measured: journal segment 1.6 s, checkpoint 1.66 s)
//! and the app is otherwise single-threaded, so every one of them froze touch input. The thread spends that time waiting on the SD service,
//! not on the CPU, so the UI keeps running. Reads stay on the caller's thread and see queued writes (`over`).
use std::{cell::RefCell, collections::HashMap, io, rc::Rc, sync::{mpsc, Arc, Mutex}, time::{Duration, Instant}};
use tresigma_core::store::{FsStorage, Storage};

enum Job { Write(String, Vec<u8>), Put(String, Vec<u8>), Remove(String) }

#[derive(Default)]
struct St { inflight: usize, over: HashMap<String, (Option<Vec<u8>>, u32)>, err: Option<String> }

/// Cheap to clone: every `EncStorage` of the session shares one writer thread, queue and overlay (a read through any handle sees every queued write).
#[derive(Clone)]
pub struct BgFs { root: std::path::PathBuf, tx: Rc<RefCell<Option<mpsc::Sender<Job>>>>, st: Arc<Mutex<St>>, stage: Rc<RefCell<HashMap<String, Vec<u8>>>>, th: Rc<RefCell<Option<std::thread::JoinHandle<()>>>> }

impl BgFs {
    pub fn new(root: std::path::PathBuf) -> Self {
        let (tx, rx) = mpsc::channel::<Job>();
        let st = Arc::new(Mutex::new(St::default()));
        let (st2, mut fs) = (st.clone(), FsStorage(root.clone()));
        let th = std::thread::Builder::new().stack_size(64 * 1024).spawn(move || {
            while let Ok(j) = rx.recv() {
                let (path, r) = match j {
                    Job::Write(p, d) => { let r = fs.write(&p, &d); (p, r) }
                    Job::Put(p, d) => { let t = format!("{p}.tmp"); let r = fs.write(&t, &d).and_then(|_| fs.rename(&t, &p)); (p, r) }
                    Job::Remove(p) => { let r = fs.remove(&p); (p, r) }
                };
                let mut s = st2.lock().unwrap();
                if let Err(e) = r { s.err.get_or_insert(format!("{path}: {e}")); }
                if let Some(o) = s.over.get_mut(&path) { o.1 -= 1; if o.1 == 0 { s.over.remove(&path); } }
                s.inflight -= 1;
            }
        }).ok();
        BgFs { root, tx: Rc::new(RefCell::new(Some(tx))), st, stage: Default::default(), th: Rc::new(RefCell::new(th)) }
    }
    fn fs(&self) -> FsStorage { FsStorage(self.root.clone()) }
    fn send(&self, path: &str, over: Option<Vec<u8>>, j: Job) -> io::Result<()> {
        let mut s = self.st.lock().unwrap();
        if let Some(e) = s.err.take() { return Err(io::Error::other(e)); } // shortcut: an earlier async failure surfaces on the next op, not on its own
        s.inflight += 1;
        let o = s.over.entry(path.to_string()).or_insert((None, 0));
        o.0 = over; o.1 += 1;
        drop(s);
        self.tx.borrow().as_ref().ok_or_else(|| io::Error::other("writer gone"))?.send(j).map_err(|_| io::Error::other("writer gone"))
    }
}

impl Storage for BgFs {
    fn read(&self, p: &str) -> io::Result<Option<Vec<u8>>> {
        if let Some((v, _)) = self.st.lock().unwrap().over.get(p) { return Ok(v.clone()); }
        self.fs().read(p)
    }
    fn write(&mut self, p: &str, d: &[u8]) -> io::Result<()> {
        if p.ends_with(".tmp") { self.stage.borrow_mut().insert(p.into(), d.to_vec()); return Ok(()); }
        self.send(p, Some(d.to_vec()), Job::Write(p.into(), d.to_vec()))
    }
    fn rename(&mut self, a: &str, b: &str) -> io::Result<()> {
        let staged = self.stage.borrow_mut().remove(a);
        match staged {
            Some(d) => self.send(b, Some(d.clone()), Job::Put(b.into(), d)),
            None => { self.settle(); self.fs().rename(a, b) }
        }
    }
    fn remove(&mut self, p: &str) -> io::Result<()> { self.stage.borrow_mut().remove(p); self.send(p, None, Job::Remove(p.into())) }
    fn list(&self, d: &str) -> io::Result<Vec<String>> {
        let mut v = self.fs().list(d)?;
        let pre = format!("{d}/");
        for (p, (c, _)) in self.st.lock().unwrap().over.iter() {
            let Some(n) = p.strip_prefix(&pre).filter(|n| !n.contains('/')) else { continue };
            match c { Some(_) => if !v.iter().any(|x| x == n) { v.push(n.into()); }, None => v.retain(|x| x != n) }
        }
        Ok(v)
    }
    fn busy(&self) -> usize { self.st.lock().unwrap().inflight }
    fn settle(&mut self) {
        let end = Instant::now() + Duration::from_secs(6);
        while self.busy() > 0 && Instant::now() < end { std::thread::sleep(Duration::from_millis(10)); }
    }
}

impl Drop for BgFs {
    fn drop(&mut self) {
        if Rc::strong_count(&self.th) > 1 { return; } // another handle is alive
        self.settle(); *self.tx.borrow_mut() = None;
        if let Some(t) = self.th.borrow_mut().take() { let _ = t.join(); }
    }
}
