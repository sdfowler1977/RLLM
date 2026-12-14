#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
extern crate self as rea_native;
include!("../core/lib.rs");
pub fn exchange(_: &std::path::Path, _: &str) -> String { String::new() }

#[path = "twin/check_report.rs"]
mod check_report;

use std::path::PathBuf;

fn fx_u16(b:&mut Vec<u8>,v:u16,le:bool){if le{b.extend_from_slice(&v.to_le_bytes())}else{b.extend_from_slice(&v.to_be_bytes())}}
fn fx_u32(b:&mut Vec<u8>,v:u32,le:bool){if le{b.extend_from_slice(&v.to_le_bytes())}else{b.extend_from_slice(&v.to_be_bytes())}}
fn fx_u64(b:&mut Vec<u8>,v:u64,le:bool){if le{b.extend_from_slice(&v.to_le_bytes())}else{b.extend_from_slice(&v.to_be_bytes())}}

/// usbmon binary header (link type 189): 48 bytes, then the payload.
fn fx_usbmon(id:u64,complete:bool,kind:u8,endpoint:u8,device:u8,bus:u16,status:u32,data:&[u8])->Vec<u8>{
    let mut b=Vec::new();
    fx_u64(&mut b,id,true);
    b.push(if complete{b'C'}else{b'S'});
    b.push(kind);
    b.push(endpoint);
    b.push(device);
    fx_u16(&mut b,bus,true);
    b.push(1);                    // setup flag: no setup packet present
    b.push(0);                    // data flag: payload present
    fx_u64(&mut b,0,true);        // ts_sec, unused by the parser
    fx_u32(&mut b,0,true);        // ts_usec, unused by the parser
    fx_u32(&mut b,status,true);
    fx_u32(&mut b,data.len() as u32,true);
    fx_u32(&mut b,data.len() as u32,true);
    b.extend_from_slice(&[0u8;8]);
    b.extend_from_slice(data);
    b
}

fn fx_pcap(packets:&[(f64,Vec<u8>)])->Vec<u8>{
    let mut b=Vec::new();
    b.extend_from_slice(&[0xd4,0xc3,0xb2,0xa1]);
    fx_u16(&mut b,2,true);fx_u16(&mut b,4,true);
    fx_u32(&mut b,0,true);fx_u32(&mut b,0,true);
    fx_u32(&mut b,65535,true);fx_u32(&mut b,189,true);
    for (t,p) in packets {
        let sec=t.floor() as u32;let usec=((t-sec as f64)*1e6) as u32;
        fx_u32(&mut b,sec,true);fx_u32(&mut b,usec,true);
        fx_u32(&mut b,p.len() as u32,true);fx_u32(&mut b,p.len() as u32,true);
        b.extend_from_slice(p);
    }
    b
}

fn fx_ks(v:&[&str])->Vec<String>{v.iter().map(|s|s.to_string()).collect()}

/// Decimal comma, as a vendor application prints it.
fn fx_comma(v:f64)->String{format!("{:.1}",v).replace('.',",")}

/// Thousands separator plus decimal comma: 1250.5 prints as "1.250,5".
fn fx_thousands(v:f64)->String{
    let s=format!("{:.1}",v);
    let (int,frac)=s.split_once('.').unwrap_or((s.as_str(),"0"));
    let digits:Vec<char>=int.chars().collect();
    let mut grouped=String::new();
    for (i,c) in digits.iter().enumerate(){
        if i>0 && (digits.len()-i)%3==0{grouped.push('.');}
        grouped.push(*c);
    }
    format!("{grouped},{frac}")
}

fn fx_field<'a>(cmd:&'a Json,kind:&str)->Option<&'a Json>{
    rea_owned::arr(rea_owned::get(cmd,"fields")).iter().find(|f|rea_owned::text(f,"kind")==kind)
}

struct Checks{bad:Vec<String>, passed:usize}
impl Checks{
    fn ok(&mut self,c:bool,m:&str){if c{self.passed+=1;}else{self.bad.push(m.to_string());}}
    fn eq<S:PartialEq+std::fmt::Debug>(&mut self,a:S,b:S,m:&str){
        if a!=b{self.bad.push(format!("{m}: got {a:?} expected {b:?}"));}else{self.passed+=1;}
    }
}

fn main(){
    // The verification runner starts a twin with no arguments, so the default has to be a
    // writable location that is not the working directory.
    let dir=match std::env::args().nth(1){
        Some(a)=>PathBuf::from(a),
        None=>std::env::temp_dir().join("rllm_usb_inference"),
    };
    std::fs::create_dir_all(&dir).unwrap();
    let mut t=Checks{bad:Vec::new(), passed:0};

    // ---------- capture A: constant | counter | flag | level | pad | crc16_modbus, a signed
    // reading, and a background poll stream on the same endpoint as the fan command.
    let fan_values=[0.0f64,25.0,50.0,75.0,100.0];
    let mut packets:Vec<(f64,Vec<u8>)>=Vec::new();
    let mut marks=String::from("[");
    let mut id=1u64;
    for (i,v) in fan_values.iter().enumerate(){
        let mut p=vec![0x5au8,i as u8,if *v!=0.0{1u8}else{0u8},*v as u8,0u8,0u8];
        let crc=usb_protocol::crc16(&p,0xa001,0xffff,true);
        p.extend_from_slice(&crc.to_le_bytes());
        let time=1.0+i as f64*0.5;
        packets.push((time,fx_usbmon(id,false,3,0x01,2,1,0,&p)));
        packets.push((time+0.01,fx_usbmon(id,true,3,0x01,2,1,0,&[])));
        id+=1;
        // The device answers with its own two bytes. Those bytes are not the command's value,
        // so they must not be fitted against the command's mark.
        packets.push((time+0.02,fx_usbmon(id,true,3,0x81,2,1,0,&[0x7eu8,*v as u8])));
        id+=1;
        if i>0{marks.push(',');}
        marks.push_str(&format!("{{\"action\":\"fan\",\"values\":[{}],\"timestamp\":{}}}",v,time));
    }
    let temps=[-5.0f64,0.0,12.0,40.0,-20.0];
    for (i,v) in temps.iter().enumerate(){
        let p=vec![0xa5u8,(*v as i8) as u8];
        let time=10.0+i as f64*0.5;
        packets.push((time,fx_usbmon(id,false,3,0x02,2,1,0,&p)));
        id+=1;
        marks.push(',');
        marks.push_str(&format!("{{\"action\":\"temp\",\"values\":[{}],\"timestamp\":{}}}",v,time));
    }
    let poll=vec![0xaau8,0x10,0x00];
    for i in 0..12{
        let time=100.0+i as f64*0.2;
        packets.push((time,fx_usbmon(id,false,3,0x01,2,1,0,&poll)));
        id+=1;
    }
    marks.push(']');

    let cap_a=dir.join("cap.pcap");
    std::fs::write(&cap_a,fx_pcap(&packets)).unwrap();
    let marks_a=dir.join("marks.json");
    std::fs::write(&marks_a,&marks).unwrap();
    let report_a=dir.join("report.md");
    let driver_a=dir.join("driver.rs");
    let args=obj(vec![
        ("path",s(cap_a.to_str().unwrap())),
        ("marks",s(marks_a.to_str().unwrap())),
        ("report",s(report_a.to_str().unwrap())),
        ("driver",s(driver_a.to_str().unwrap())),
    ]);
    let result=match usb_protocol::run("usb_analyze",&args){
        Ok(v)=>v,
        Err(e)=>{println!("ANALYZE_A_FAILED {e}");std::process::exit(1);}
    };

    let commands=rea_owned::arr(rea_owned::get(&result,"commands"));
    // The poll stream would otherwise form a spurious third command on endpoint 0x01.
    t.eq(commands.len(),3,"command count");
    let kinds_of=|name:&str|->Vec<String>{
        commands.iter().filter(|c|rea_owned::text(c,"action")==name)
            .flat_map(|c|rea_owned::arr(rea_owned::get(c,"fields")).iter()
                .map(|f|rea_owned::text(f,"kind").to_string()).collect::<Vec<_>>())
            .collect()
    };
    t.eq(kinds_of("fan"),fx_ks(&["constant","counter","flag","value","constant","constant","checksum"]),"fan field kinds");
    t.eq(kinds_of("temp"),fx_ks(&["constant","signed"]),"temp field kinds");
    t.eq(kinds_of("fan reply"),fx_ks(&["constant","unknown"]),"reply field kinds");
    t.eq(rea_owned::arr(rea_owned::get(&result,"background_frames")).len(),12,"background poll frames");
    t.eq(rea_owned::arr(rea_owned::get(&result,"status_report_frames")).len(),0,"status report frames");
    t.eq(rea_owned::arr(rea_owned::get(&result,"urb_pairs")).len(),10,"urb pairs");

    if let Some(fan)=commands.iter().find(|c|rea_owned::text(c,"action")=="fan"){
        if let Some(flag)=fx_field(fan,"flag"){
            let bits=rea_owned::arr(rea_owned::get(flag,"bits"));
            t.eq(bits.len(),1,"flag bit count");
            if bits.len()==1{t.eq(bits[0].string(),"0".to_string(),"flag bit index");}
        } else {t.ok(false,"fan has a flag field");}
        if let Some(value)=fx_field(fan,"value"){
            t.eq(rea_owned::get(value,"scale").string(),"1".to_string(),"fan level scale");
            t.eq(rea_owned::num(value,"width"),1,"fan level width");
        } else {t.ok(false,"fan has a level field");}
        if let Some(sum)=fx_field(fan,"checksum"){
            t.eq(rea_owned::text(sum,"algorithm").to_string(),"crc16_modbus".to_string(),"checksum algorithm");
            t.eq(rea_owned::num(sum,"offset"),6,"checksum offset");
        } else {t.ok(false,"fan has a checksum field");}
    } else {t.ok(false,"fan command present");}

    let report=std::fs::read_to_string(&report_a).unwrap_or_default();
    t.ok(report.contains("## fan"),"report has a fan section");
    t.ok(report.contains("## temp"),"report has a temp section");
    t.ok(report.contains("## fan reply"),"report has a reply section");
    t.ok(report.contains("Background traffic"),"report notes set-aside background traffic");
    t.ok(report.contains("crc16_modbus"),"report names the checksum algorithm");
    let driver=std::fs::read_to_string(&driver_a).unwrap_or_default();
    t.ok(driver.contains("fn packet("),"emitted driver defines packet");
    t.ok(driver.contains("\"fan\" =>"),"emitted driver handles the fan action");
    t.ok(driver.contains("\"temp\" =>"),"emitted driver handles the temp action");

    // ---------- capture B: decimal comma and thousands separator observations.
    let mut packets_b:Vec<(f64,Vec<u8>)>=Vec::new();
    let mut marks_b=String::from("[");
    let mut id=1u64;
    let deci:[(f64,u8);3]=[(12.5,125),(20.0,200),(7.5,75)];
    for (i,(v,raw)) in deci.iter().enumerate(){
        let p=vec![0xc3u8,*raw];
        let time=1.0+i as f64;
        packets_b.push((time,fx_usbmon(id,false,3,0x03,2,1,0,&p)));
        id+=1;
        if i>0{marks_b.push(',');}
        marks_b.push_str(&format!("{{\"action\":\"deci\",\"values\":[\"{}\"],\"timestamp\":{}}}",fx_comma(*v),time));
    }
    let thou:[(f64,u16);3]=[(1250.5,2501),(2000.5,4001),(1750.5,3501)];
    for (i,(v,raw)) in thou.iter().enumerate(){
        let p=vec![0xc4u8,(*raw & 0xff) as u8,(*raw >> 8) as u8];
        let time=10.0+i as f64;
        packets_b.push((time,fx_usbmon(id,false,3,0x04,2,1,0,&p)));
        id+=1;
        marks_b.push(',');
        marks_b.push_str(&format!("{{\"action\":\"thou\",\"values\":[\"{}\"],\"timestamp\":{}}}",fx_thousands(*v),time));
    }
    marks_b.push(']');
    let cap_b=dir.join("cap_b.pcap");
    std::fs::write(&cap_b,fx_pcap(&packets_b)).unwrap();
    let marks_bp=dir.join("marks_b.json");
    std::fs::write(&marks_bp,&marks_b).unwrap();
    let args_b=obj(vec![("path",s(cap_b.to_str().unwrap())),("marks",s(marks_bp.to_str().unwrap()))]);
    let result_b=match usb_protocol::run("usb_analyze",&args_b){
        Ok(v)=>v,
        Err(e)=>{println!("ANALYZE_B_FAILED {e}");std::process::exit(1);}
    };
    let commands_b=rea_owned::arr(rea_owned::get(&result_b,"commands"));
    t.eq(commands_b.len(),2,"capture B command count");
    if let Some(deci_cmd)=commands_b.iter().find(|c|rea_owned::text(c,"action")=="deci"){
        let kinds:Vec<String>=rea_owned::arr(rea_owned::get(deci_cmd,"fields")).iter()
            .map(|f|rea_owned::text(f,"kind").to_string()).collect();
        t.eq(kinds,fx_ks(&["constant","value"]),"decimal comma field kinds");
        if let Some(v)=fx_field(deci_cmd,"value"){
            t.eq(rea_owned::get(v,"scale").string(),"10".to_string(),"decimal comma scale");
        } else {t.ok(false,"decimal comma value field");}
    } else {t.ok(false,"decimal comma command present");}
    if let Some(thou_cmd)=commands_b.iter().find(|c|rea_owned::text(c,"action")=="thou"){
        if let Some(v)=fx_field(thou_cmd,"value"){
            t.eq(rea_owned::get(v,"scale").string(),"2".to_string(),"thousands separator scale");
            t.eq(rea_owned::num(v,"width"),2,"thousands separator width");
        } else {t.ok(false,"thousands separator value field");}
    } else {t.ok(false,"thousands separator command present");}

    // ---------- capture C: a packed sub-byte field beside bits that vary independently.
    let mut packets_c:Vec<(f64,Vec<u8>)>=Vec::new();
    let mut marks_c=String::from("[");
    let mut id=1u64;
    let packed:[(f64,u8);4]=[(1.0,0x01),(2.0,0x32),(4.0,0x14),(7.0,0x27)];
    for (i,(v,raw)) in packed.iter().enumerate(){
        let p=vec![0xd2u8,*raw];
        let time=1.0+i as f64;
        packets_c.push((time,fx_usbmon(id,false,3,0x05,2,1,0,&p)));
        id+=1;
        if i>0{marks_c.push(',');}
        marks_c.push_str(&format!("{{\"action\":\"bit\",\"values\":[{}],\"timestamp\":{}}}",v,time));
    }
    marks_c.push(']');
    let cap_c=dir.join("cap_c.pcap");
    std::fs::write(&cap_c,fx_pcap(&packets_c)).unwrap();
    let marks_cp=dir.join("marks_c.json");
    std::fs::write(&marks_cp,&marks_c).unwrap();
    let driver_c=dir.join("driver_c.rs");
    let args_c=obj(vec![
        ("path",s(cap_c.to_str().unwrap())),
        ("marks",s(marks_cp.to_str().unwrap())),
        ("driver",s(driver_c.to_str().unwrap())),
    ]);
    let result_c=match usb_protocol::run("usb_analyze",&args_c){
        Ok(v)=>v,
        Err(e)=>{println!("ANALYZE_C_FAILED {e}");std::process::exit(1);}
    };
    let commands_c=rea_owned::arr(rea_owned::get(&result_c,"commands"));
    t.eq(commands_c.len(),1,"capture C command count");
    if let Some(cmd)=commands_c.first(){
        let kinds:Vec<String>=rea_owned::arr(rea_owned::get(cmd,"fields")).iter()
            .map(|f|rea_owned::text(f,"kind").to_string()).collect();
        t.eq(kinds,fx_ks(&["constant","bitfield"]),"packed field kinds");
        if let Some(bf)=fx_field(cmd,"bitfield"){
            t.ok(matches!(rea_owned::get(bf,"base_varying"),Json::Bool(true)),"packed field reports unexplained varying bits");
            t.ok(rea_owned::text(bf,"note").contains("not explained"),"packed field carries an explanatory note");
            t.eq(rea_owned::num(bf,"bit_length"),3,"packed field bit length");
            t.eq(rea_owned::num(bf,"bit_offset"),0,"packed field bit offset");
        } else {t.ok(false,"packed field present");}
    } else {t.ok(false,"capture C command present");}

    // ---------- an unreadable observation is an error, never a silent drop.
    let bad_marks=dir.join("bad_marks.json");
    std::fs::write(&bad_marks,"[{\"action\":\"fan\",\"values\":[\"abc\"],\"timestamp\":1.0}]").unwrap();
    let bad_args=obj(vec![("path",s(cap_a.to_str().unwrap())),("marks",s(bad_marks.to_str().unwrap()))]);
    match usb_protocol::run("usb_analyze",&bad_args){
        Ok(_)=>t.ok(false,"unreadable observation must fail the analysis"),
        Err(e)=>t.ok(e.contains("not a number"),"unreadable observation error text"),
    }

    // ---------- replay and mark validation.
    match usb_protocol::run("usb_replay",&obj(vec![("driver_binary",s(""))])){
        Ok(_)=>t.ok(false,"usb_replay must reject an empty driver binary"),
        Err(e)=>t.ok(e.contains("driver_binary"),"usb_replay rejection text"),
    }
    let mark_path=dir.join("mark_test.json");
    match usb_protocol::run("usb_mark",&obj(vec![
        ("path",s(mark_path.to_str().unwrap())),("action",s("fan")),("values",obj(vec![])),
    ])){
        Ok(_)=>t.ok(false,"usb_mark must reject an unreadable value at write time"),
        Err(e)=>t.ok(e.contains("not a number"),"usb_mark rejection text"),
    }

    // ---------- round-trip oracle, computed from the capture construction rather than
    // from the inferred model, so the emitted driver is checked against reality.
    let mut fan_p=vec![0x5au8,2u8,1u8,25u8,0u8,0u8];
    let fan_crc=usb_protocol::crc16(&fan_p,0xa001,0xffff,true);
    fan_p.extend_from_slice(&fan_crc.to_le_bytes());
    let expected=format!(
        "OK driver fan 25 2 {}\nOK driver temp -20 0 {}\nERR driver fan 300 0\nERR driver_c bit 1 0\n",
        rea_owned::hex(&fan_p),
        rea_owned::hex(&vec![0xa5u8,0xecu8]),
    );
    let expected_path=dir.join("expected_tx.txt");
    std::fs::write(&expected_path,expected).unwrap();

    println!("DRIVER {}",driver_a.display());
    println!("DRIVER_C {}",driver_c.display());
    println!("EXPECTED {}",expected_path.display());
    println!("REPORT {}",report_a.display());
    if t.bad.is_empty(){
        println!("ALL_CHECKS_PASSED");
        check_report::publish_count("usb_inference", t.passed);
    } else {
        for m in &t.bad{println!("FAIL {m}");}
        std::process::exit(1);
    }
}
