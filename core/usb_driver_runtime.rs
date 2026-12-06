fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if s.len()%2!=0 || !s.is_ascii(){return Err("Invalid hex".into());}
    (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).map_err(|e|e.to_string())).collect()
}
fn encoded(bytes: &[u8]) -> String { bytes.iter().map(|v|format!("{v:02x}")).collect() }

struct Library(*mut std::ffi::c_void);
impl Library {
    unsafe fn open()->Result<Self,String>{
        #[cfg(windows)] {
            #[link(name="kernel32")] unsafe extern "system" {fn LoadLibraryW(p:*const u16)->*mut std::ffi::c_void;}
            let name:Vec<u16>="libusb-1.0.dll".encode_utf16().chain(Some(0)).collect();
            let p=unsafe{LoadLibraryW(name.as_ptr())};if !p.is_null(){return Ok(Self(p));}
        }
        #[cfg(unix)] {
            unsafe extern "C"{fn dlopen(p:*const i8,flags:i32)->*mut std::ffi::c_void;}
            for name in ["libusb-1.0.so.0","libusb-1.0.so","libusb-1.0.dylib"] {let name=std::ffi::CString::new(name).unwrap();let p=unsafe{dlopen(name.as_ptr(),2)};if !p.is_null(){return Ok(Self(p));}}
        }
        Err("Install the native libusb runtime for this platform".into())
    }
    unsafe fn symbol<T:Copy>(&self,name:&str)->Result<T,String>{
        let name=std::ffi::CString::new(name).map_err(|e|e.to_string())?;
        #[cfg(windows)] let p={#[link(name="kernel32")]unsafe extern "system"{fn GetProcAddress(h:*mut std::ffi::c_void,n:*const i8)->*mut std::ffi::c_void;}unsafe{GetProcAddress(self.0,name.as_ptr())}};
        #[cfg(unix)] let p={unsafe extern "C"{fn dlsym(h:*mut std::ffi::c_void,n:*const i8)->*mut std::ffi::c_void;}unsafe{dlsym(self.0,name.as_ptr())}};
        if p.is_null(){return Err(format!("Native USB symbol {:?} absent",name));}
        Ok(unsafe{std::mem::transmute_copy(&p)})
    }
}
impl Drop for Library{fn drop(&mut self){unsafe{
    #[cfg(windows)]{#[link(name="kernel32")]unsafe extern "system"{fn FreeLibrary(h:*mut std::ffi::c_void)->i32;}FreeLibrary(self.0);}
    #[cfg(unix)]{unsafe extern "C"{fn dlclose(h:*mut std::ffi::c_void)->i32;}dlclose(self.0);}
}}}
unsafe fn usb_send(vid:u16,pid:u16,interface:i32,endpoint:u8,kind:u8,setup:&[u8],packet:&[u8],read_endpoint:Option<u8>)->Result<Vec<u8>,String>{
    type Ptr=*mut std::ffi::c_void;
    let lib=unsafe{Library::open()?};
    let init:unsafe extern "C" fn(*mut Ptr)->i32=unsafe{lib.symbol("libusb_init")?};
    let exit:unsafe extern "C" fn(Ptr)=unsafe{lib.symbol("libusb_exit")?};
    let open:unsafe extern "C" fn(Ptr,u16,u16)->Ptr=unsafe{lib.symbol("libusb_open_device_with_vid_pid")?};
    let close:unsafe extern "C" fn(Ptr)=unsafe{lib.symbol("libusb_close")?};
    let claim:unsafe extern "C" fn(Ptr,i32)->i32=unsafe{lib.symbol("libusb_claim_interface")?};
    let release:unsafe extern "C" fn(Ptr,i32)->i32=unsafe{lib.symbol("libusb_release_interface")?};
    type Transfer=unsafe extern "C" fn(Ptr,u8,*mut u8,i32,*mut i32,u32)->i32;
    let interrupt:Transfer=unsafe{lib.symbol("libusb_interrupt_transfer")?};
    let bulk:Transfer=unsafe{lib.symbol("libusb_bulk_transfer")?};
    let control:unsafe extern "C" fn(Ptr,u8,u8,u16,u16,*mut u8,u16,u32)->i32=unsafe{lib.symbol("libusb_control_transfer")?};
    let mut context=std::ptr::null_mut();let status=unsafe{init(&mut context)};if status!=0{return Err(format!("libusb init {status}"));}
    let handle=unsafe{open(context,vid,pid)};
    if handle.is_null(){unsafe{exit(context)};return Err("USB device could not be opened".into());}
    let result=(||{
        let status=unsafe{claim(handle,interface)};if status!=0{return Err(format!("Claim interface {status}"));}
        let mut bytes=packet.to_vec();let mut transferred=0;
        let result=(||{
            if kind==2 {
                if setup.len()!=8{return Err("Control transfer setup packet absent".into());}
                let size=u16::from_le_bytes([setup[6],setup[7]]) as usize;
                if setup[0]&128!=0{bytes.resize(size,0);}
                if bytes.len()>u16::MAX as usize{return Err("Control payload exceeds u16 length".into());}
                let count=unsafe{control(handle,setup[0],setup[1],u16::from_le_bytes([setup[2],setup[3]]),u16::from_le_bytes([setup[4],setup[5]]),bytes.as_mut_ptr(),bytes.len() as u16,3000)};
                if count<0{return Err(format!("USB control status={count}"));}bytes.truncate(count as usize);
                if setup[0]&128!=0{return Ok(bytes);}
            }else{
                let transfer=if kind==3{bulk}else{interrupt};
                let status=unsafe{transfer(handle,endpoint,bytes.as_mut_ptr(),bytes.len() as i32,&mut transferred,3000)};
                if status!=0 || transferred as usize!=bytes.len(){return Err(format!("USB transfer status={status} bytes={transferred}"));}
            }
            if let Some(endpoint)=read_endpoint{let mut reply=vec![0;65536];let mut count=0;let transfer=if kind==3{bulk}else{interrupt};let status=unsafe{transfer(handle,endpoint,reply.as_mut_ptr(),reply.len() as i32,&mut count,3000)};if status!=0{return Err(format!("USB read status={status} bytes={count}"));}reply.truncate(count as usize);Ok(reply)}else{Ok(vec![])}
        })();
        unsafe{release(handle,interface)};result
    })();
    unsafe{close(handle);exit(context)};result
}
fn execute()->Result<(),String>{
    let args:Vec<String>=std::env::args().collect();
    if args.len()<4{return Err("Usage: driver ACTION CSV_VALUES COUNTER [--fixture LOOPBACK:PORT | --usb VID:PID INTERFACE]".into());}
    let values:Vec<f64>=args[2].split(',').filter(|v|!v.is_empty()).map(|v|v.parse().map_err(|e|format!("{e}"))).collect::<Result<_,_>>()?;
    let counter=args[3].parse().map_err(|e|format!("{e}"))?;
    let (endpoint,p)=packet(&args[1],&values,counter)?;
    println!("endpoint={endpoint:02x} tx={}",encoded(&p));
    if args.get(4).map(String::as_str)==Some("--fixture"){
        let addr:std::net::SocketAddr=args.get(5).ok_or("Missing fixture address")?.parse().map_err(|e|format!("{e}"))?;
        let mut stream=std::net::TcpStream::connect_timeout(&addr,std::time::Duration::from_secs(3)).map_err(|e|e.to_string())?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(3))).map_err(|e|e.to_string())?;
        stream.write_all(&[endpoint]).and_then(|_|stream.write_all(&(p.len() as u32).to_le_bytes())).and_then(|_|stream.write_all(&p)).map_err(|e|e.to_string())?;
        let mut size=[0;4];stream.read_exact(&mut size).map_err(|e|e.to_string())?;let size=u32::from_le_bytes(size) as usize;
        if size>65536{return Err("Fixture reply is over USB transfer size".into());}let mut reply=vec![0;size];stream.read_exact(&mut reply).map_err(|e|e.to_string())?;
        println!("fixture_response={}",encoded(&reply));
        if args.get(6).map(String::as_str)==Some("--expect") && reply!=decode_hex(args.get(7).ok_or("Missing expected reply")?)?{return Err("Fixture reply did not match the requested expectation".into());}
    }else if args.get(4).map(String::as_str)==Some("--usb"){
        let (vid,pid)=args.get(5).and_then(|s|s.split_once(':')).ok_or("Expected VID:PID")?;
        let vid=u16::from_str_radix(vid,16).map_err(|e|e.to_string())?;let pid=u16::from_str_radix(pid,16).map_err(|e|e.to_string())?;
        let interface=args.get(6).ok_or("Missing interface")?.parse().map_err(|e|format!("{e}"))?;
        let (kind,setup)=transfer_metadata(&args[1]);
        let read_endpoint=if let Some(i)=args.iter().position(|a|a=="--read-endpoint"){Some(args.get(i+1).ok_or("Missing read endpoint")?.parse::<u8>().map_err(|e|e.to_string())?)}else{None};
        let response=unsafe{usb_send(vid,pid,interface,endpoint,kind,&setup,&p,read_endpoint)?};println!("USB transfer completed response={}",encoded(&response));
        if let Some(i)=args.iter().position(|a|a=="--expect"){if response!=decode_hex(args.get(i+1).ok_or("Missing expected reply")?)?{return Err("USB response differs from expectation".into());}}
    }
    Ok(())
}
fn main(){if let Err(e)=execute(){eprintln!("{e}");std::process::exit(1);}}
