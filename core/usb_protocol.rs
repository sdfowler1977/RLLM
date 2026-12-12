use super::{Json, Json::*, obj, s, Result};
use super::rea_owned::*;
use std::{collections::BTreeMap, path::Path, process::Command};

#[derive(Clone)]
struct Transfer { frame: usize, time: f64, id: u64, bus: u16, device: u16, endpoint: u8, kind: u8, complete: bool, status: i32, setup: Vec<u8>, data: Vec<u8> }
fn u16at(b:&[u8],p:usize,le:bool)->Result<u16>{let a=b.get(p..p+2).ok_or("Truncated u16")?.try_into().unwrap();Ok(if le{u16::from_le_bytes(a)}else{u16::from_be_bytes(a)})}
fn u32at(b:&[u8],p:usize,le:bool)->Result<u32>{let a=b.get(p..p+4).ok_or("Truncated u32")?.try_into().unwrap();Ok(if le{u32::from_le_bytes(a)}else{u32::from_be_bytes(a)})}
fn u64at(b:&[u8],p:usize,le:bool)->Result<u64>{let a=b.get(p..p+8).ok_or("Truncated u64")?.try_into().unwrap();Ok(if le{u64::from_le_bytes(a)}else{u64::from_be_bytes(a)})}
fn packet(b:&[u8],link:u32,frame:usize,time:f64,le:bool)->Result<Transfer>{
    let mut t=Transfer{frame,time,id:0,bus:0,device:0,endpoint:0,kind:0,complete:false,status:0,setup:vec![],data:vec![]};
    match link {
        249=>{
            let h=u16at(b,0,true)? as usize;
            if h<27 || h>b.len(){return Err(format!("Frame {frame}: invalid USBPcap header length"));}
            t.id=u64at(b,2,true)?;t.status=u32at(b,10,true)? as i32;t.complete=b[16]&1!=0;
            t.bus=u16at(b,17,true)?;t.device=u16at(b,19,true)?;t.endpoint=b[21];t.kind=b[22];
            let len=u32at(b,23,true)? as usize;
            let data=b.get(h..h.checked_add(len).ok_or("USB length overflow")?).ok_or("Truncated USBPcap payload")?;
            if t.kind==2 && h>=28 && b[27]==0 && data.len()>=8 {t.setup=data[..8].to_vec();t.data=data[8..].to_vec();}else{t.data=data.to_vec();}
        },
        189|220=>{
            let h=if link==220{64}else{48};
            if b.len()<h{return Err(format!("Frame {frame}: truncated usbmon header"));}
            t.id=u64at(b,0,le)?;t.complete=b[8]==b'C';t.kind=match b[9]{0=>0,1=>1,2=>2,3=>3,_=>255};
            t.endpoint=b[10];t.device=b[11] as u16;t.bus=u16at(b,12,le)?;t.status=u32at(b,28,le)? as i32;
            if b[14]==0 {t.setup=b[40..48].to_vec();}
            let len=u32at(b,36,le)? as usize;
            if b[15]==0 {t.data=b.get(h..h.checked_add(len).ok_or("USB length overflow")?).ok_or("Truncated usbmon payload")?.to_vec();}
        },
        _=>return Err(format!("Frame {frame}: link type {link} is not USBPcap or usbmon")),
    }
    Ok(t)
}
fn capture(b:&[u8])->Result<Vec<Transfer>>{
    if b.len()<12{return Err("Capture header truncated".into());}
    let mut out=Vec::new();
    if b[..4]==[0x0a,0x0d,0x0d,0x0a] {
        let(mut p,mut le)=(0,true);let mut interfaces:Vec<(u32,f64)>=Vec::new();
        while p<b.len(){
            if b.get(p..p+4)==Some(&[0x0a,0x0d,0x0d,0x0a]) {le=match b.get(p+8..p+12){Some([0x4d,0x3c,0x2b,0x1a])=>true,Some([0x1a,0x2b,0x3c,0x4d])=>false,_=>return Err("Invalid pcapng byte order".into())}; interfaces.clear();}
            let kind=u32at(b,p,le)?;let len=u32at(b,p+4,le)? as usize;
            if len<12 || len%4!=0 || p.checked_add(len).map_or(true,|end|end>b.len()) || u32at(b,p+len-4,le)? as usize!=len{return Err(format!("Invalid pcapng block at {p}"));}
            let block=&b[p..p+len];
            if kind==1 {
                let mut resolution=1e-6;let mut q=16;
                while q+4<=len-4 {let code=u16at(block,q,le)?;let size=u16at(block,q+2,le)? as usize;q+=4;if code==0{break;}let v=block.get(q..q+size).ok_or("Truncated interface option")?;
                    if code==9 && size==1 {resolution=if v[0]&128!=0{2f64.powi(-((v[0]&127) as i32))}else{10f64.powi(-(v[0] as i32))};}q+=(size+3)&!3;
                }
                interfaces.push((u16at(block,8,le)? as u32,resolution));
            } else if kind==6 {
                let id=u32at(block,8,le)? as usize;let (link,res)=*interfaces.get(id).ok_or("pcapng references missing interface")?;
                let ticks=((u32at(block,12,le)? as u64)<<32)|u32at(block,16,le)? as u64;
                let cap=u32at(block,20,le)? as usize;let payload=block.get(28..28+cap).filter(|_|28+cap<=len-4).ok_or("Truncated enhanced packet")?;
                out.push(packet(payload,link,out.len()+1,ticks as f64*res,le)?);
            }
            p+=len;
        }
    } else {
        let(le,nano)=match &b[..4]{[0xd4,0xc3,0xb2,0xa1]=>(true,false),[0xa1,0xb2,0xc3,0xd4]=>(false,false),[0x4d,0x3c,0xb2,0xa1]=>(true,true),[0xa1,0xb2,0x3c,0x4d]=>(false,true),_=>return Err("Not pcap or pcapng".into())};
        let link=u32at(b,20,le)?&0xffff;let mut p=24;
        while p<b.len(){let sec=u32at(b,p,le)?;let frac=u32at(b,p+4,le)?;let len=u32at(b,p+8,le)? as usize;p+=16;
            let end=p.checked_add(len).ok_or("Capture length overflow")?;let data=b.get(p..end).ok_or("Truncated pcap packet")?;
            out.push(packet(data,link,out.len()+1,sec as f64+frac as f64/if nano{1e9}else{1e6},le)?);p=end;
        }
    }
    Ok(out)
}
fn is_submit(t:&Transfer)->bool{t.endpoint&128==0 && !t.complete}
fn is_reply(t:&Transfer)->bool{t.endpoint&128!=0 && t.complete}
fn transfer_json(t:&Transfer)->Json{obj(vec![("frame",n(t.frame)),("timestamp",n(t.time)),("urb_id",n(t.id)),("bus",n(t.bus)),("device",n(t.device)),("endpoint",n(t.endpoint)),("transfer_type",s(match t.kind{0=>"isochronous",1=>"interrupt",2=>"control",3=>"bulk",_=>"unknown"})),("phase",s(if t.complete{"complete"}else{"submit"})),("status",n(t.status)),("setup_hex",s(&hex(&t.setup))),("data_hex",s(&hex(&t.data)))])}

pub fn crc16(b:&[u8],poly:u16,initial:u16,reflected:bool)->u16 {
    let mut c=initial;
    for &v in b {if reflected{c^=v as u16;for _ in 0..8{c=if c&1!=0{(c>>1)^poly}else{c>>1};}}else{c^=(v as u16)<<8;for _ in 0..8{c=if c&0x8000!=0{(c<<1)^poly}else{c<<1};}}}c
}
pub fn crc8(b:&[u8],poly:u8,initial:u8,reflected:bool)->u8 {
    let mut c=initial;
    for &v in b {if reflected{c^=v;for _ in 0..8{c=if c&1!=0{(c>>1)^poly}else{c>>1};}}else{c^=v;for _ in 0..8{c=if c&0x80!=0{(c<<1)^poly}else{c<<1};}}}c
}

/// Accepts what a vendor app prints: decimal comma, thousands separator, trailing unit text.
fn parse_number(raw:&str)->Option<f64>{
    let mut tok=String::new();
    for c in raw.chars(){
        if c.is_ascii_digit()||c=='+'||c=='-'||c=='.'||c==','{tok.push(c);}
        else if tok.is_empty(){continue;}
        else{break;}
    }
    if tok.is_empty(){return None;}
    let has_comma=tok.contains(',');
    let has_dot=tok.contains('.');
    let norm=if has_comma&&has_dot{
        if tok.rfind(',')>tok.rfind('.'){tok.replace('.',"").replace(',',".")}else{tok.replace(',',"")}
    }else if has_comma{
        let parts:Vec<&str>=tok.split(',').collect();
        let thousands=parts.len()>1 && parts[1..].iter().all(|p|p.len()==3);
        if thousands{tok.replace(',',"")}else{tok.replace(',',".")}
    }else{tok};
    norm.parse::<f64>().ok()
}

/// An observation that cannot be read as a number is an error, never a silent drop:
/// dropping one shifts the component index and silently changes which field is fitted.
fn values(j:&Json)->Result<Vec<f64>>{
    let items:Vec<&Json>=if let Arr(a)=j{a.iter().collect()}else if *j==Null{vec![]}else{vec![j]};
    let mut out=Vec::new();
    for v in items{
        let parsed=match v{Num(x)|Str(x)=>parse_number(x),_=>None};
        match parsed{Some(f)=>out.push(f),None=>return Err(format!("Observation value {} is not a number",v.string()))}
    }
    Ok(out)
}

fn numeric(b:&[u8],at:usize,width:usize,be:bool)->u64{let mut v=0;for i in 0..width{v|=(b[at+i] as u64)<<((if be{width-1-i}else{i})*8);}v}
fn signed(v:u64,width:usize)->i64{let bits=width*8;if bits>=64{v as i64}else{((v<<(64-bits))as i64)>>(64-bits)}}
fn bits_of(v:u64,off:usize,len:usize)->u64{if len>=64{v>>off}else{(v>>off)&((1u64<<len)-1)}}

#[derive(Clone)]
struct Sample { t:Transfer, values:Vec<f64> }

/// Minimum three observations, matching the documented "3+ values per setting".
const MIN_FIT:usize=3;

fn fit_line(raw:&dyn Fn(&Sample)->f64,samples:&[Sample],component:usize)->Option<(f64,f64)>{
    if samples.len()<MIN_FIT || samples.iter().any(|x|x.values.len()<=component){return None;}
    let fit=|omit:usize|->Option<(f64,f64)>{
        let a=samples.iter().enumerate().find(|(i,_)|*i!=omit)?.1;
        let b=samples.iter().enumerate().find(|(i,x)|*i!=omit && (x.values[component]-a.values[component]).abs()>1e-9)?.1;
        let slope=(raw(b)-raw(a))/(b.values[component]-a.values[component]);
        if slope.abs()<1e-9{return None;}
        Some((slope,raw(a)-slope*a.values[component]))
    };
    let (a,b)=fit(usize::MAX)?;
    for i in 0..samples.len(){let (x,y)=fit(i)?;if (x-a).abs()>1e-6 || (y-b).abs()>1e-6{return None;}}
    if samples.iter().all(|x|(x.values[component]*a+b).round()==raw(x)){Some((a,b))}else{None}
}
fn linear(samples:&[Sample],at:usize,width:usize,be:bool,component:usize)->Option<(f64,f64)>{
    if at+width>samples[0].t.data.len(){return None;}
    fit_line(&|x:&Sample|numeric(&x.t.data,at,width,be) as f64,samples,component)
}
fn linear_signed(samples:&[Sample],at:usize,width:usize,be:bool,component:usize)->Option<(f64,f64)>{
    if at+width>samples[0].t.data.len(){return None;}
    fit_line(&|x:&Sample|signed(numeric(&x.t.data,at,width,be),width) as f64,samples,component)
}
fn linear_bits(samples:&[Sample],at:usize,width:usize,be:bool,off:usize,len:usize,component:usize)->Option<(f64,f64)>{
    if at+width>samples[0].t.data.len(){return None;}
    fit_line(&|x:&Sample|bits_of(numeric(&x.t.data,at,width,be),off,len) as f64,samples,component)
}

/// A level taken as a few steps by thresholds: raw values are few, ordered and non-overlapping.
fn steps(samples:&[Sample],at:usize,width:usize,be:bool,component:usize)->Option<Vec<(f64,f64,u64)>>{
    if samples.len()<MIN_FIT || samples.iter().any(|x|x.values.len()<=component){return None;}
    if at+width>samples[0].t.data.len(){return None;}
    let mut by_raw:BTreeMap<u64,(f64,f64)>=BTreeMap::new();
    for x in samples{let v=x.values[component];let r=numeric(&x.t.data,at,width,be);
        by_raw.entry(r).and_modify(|e|{e.0=e.0.min(v);e.1=e.1.max(v);}).or_insert((v,v));}
    if by_raw.len()<2 || by_raw.len()>8 || by_raw.len()>=samples.len(){return None;}
    let ordered:Vec<(u64,(f64,f64))>=by_raw.into_iter().collect();
    let mut spans=Vec::new();
    for (raw,(lo,hi)) in &ordered{spans.push((*lo,*hi,*raw));}
    for w in spans.windows(2){if w[0].1>=w[1].0{return None;}}
    if !spans.windows(2).all(|w|w[0].2<=w[1].2){return None;}
    Some(spans)
}

/// A bit that is clear for every zero observation and set for every non-zero one.
fn flags(samples:&[Sample],at:usize,component:usize)->Option<Vec<usize>>{
    if samples.len()<2 || samples.iter().any(|x|x.values.len()<=component){return None;}
    if at>=samples[0].t.data.len(){return None;}
    let (zeros,nonzeros):(Vec<&Sample>,Vec<&Sample>)=samples.iter().partition(|x|x.values[component]==0.0);
    if zeros.is_empty()||nonzeros.is_empty(){return None;}
    let mut out=Vec::new();
    for bit in 0..8u32{
        let mask=1u8<<bit;
        if zeros.iter().all(|x|x.t.data[at]&mask==0) && nonzeros.iter().all(|x|x.t.data[at]&mask!=0){out.push(bit as usize);}
    }
    if out.is_empty(){return None;}
    // Every other bit in the byte has to be identical, otherwise this byte carries a level
    // as well and the shared high bit is a coincidence, not an on/off flag.
    let rest=!out.iter().fold(0u8,|a,b|a|(1u8<<*b));
    if samples.iter().any(|x|x.t.data[at]&rest!=samples[0].t.data[at]&rest){return None;}
    Some(out)
}

/// Checksums are searched at every offset, not only the trailing bytes.
fn find_checksum(samples:&[Sample],len:usize)->Option<(usize,usize,String,bool,u16,u16,bool)>{
    if samples.len()<MIN_FIT{return None;}
    const CRC16S:[(&str,u16,u16,bool);5]=[
        ("crc16_modbus",0xa001,0xffff,true),("crc16_arc",0xa001,0,true),
        ("crc16_ccitt_false",0x1021,0xffff,false),("crc16_xmodem",0x1021,0,false),
        ("crc16_kermit",0x8408,0,true)];
    const CRC8S:[(&str,u8,u8,bool);2]=[("crc8",0x07,0x00,false),("crc8_maxim",0x8c,0x00,true)];
    for width in [2usize,1usize]{
        if len<=width{continue;}
        for at in (1..=len-width).rev(){
            let head=&samples[0].t.data[..at];
            for (name,poly,init,refl) in CRC16S{if width!=2{continue;}
                for be in [false,true]{
                    if samples.iter().all(|x|crc16(&x.t.data[..at],poly,init,refl) as u64==numeric(&x.t.data,at,2,be)){
                        return Some((at,2,name.to_string(),be,poly,init,refl));
                    }
                }
            }
            for (name,poly,init,refl) in CRC8S{if width!=1{continue;}
                if samples.iter().all(|x|crc8(&x.t.data[..at],poly,init,refl)==x.t.data[at]){
                    return Some((at,1,name.to_string(),false,poly as u16,init as u16,refl));
                }
            }
            if width==1{
                for (name,calc) in [
                    ("sum8",Box::new(|h:&[u8]|h.iter().fold(0u8,|a,b|a.wrapping_add(*b))) as Box<dyn Fn(&[u8])->u8>),
                    ("neg_sum8",Box::new(|h:&[u8]|h.iter().fold(0u8,|a,b|a.wrapping_add(*b)).wrapping_neg())),
                    ("inv_sum8",Box::new(|h:&[u8]|!h.iter().fold(0u8,|a,b|a.wrapping_add(*b)))),
                    ("xor8",Box::new(|h:&[u8]|h.iter().fold(0u8,|a,b|a^b))),
                ]{
                    if samples.iter().all(|x|calc(&x.t.data[..at])==x.t.data[at]){return Some((at,1,name.to_string(),false,0,0,false));}
                }
            } else {
                for be in [false,true]{
                    if samples.iter().all(|x|{let sum=x.t.data[..at].iter().fold(0u16,|a,b|a.wrapping_add(*b as u16));sum==numeric(&x.t.data,at,2,be) as u16}){
                        return Some((at,2,"sum16".to_string(),be,0,0,false));
                    }
                }
            }
        }
    }
    None
}

fn infer(samples:&[Sample])->Vec<Json>{
    if samples.is_empty(){return vec![];}
    let len=samples[0].t.data.len();
    if len==0 || samples.iter().any(|x|x.t.data.len()!=len){return vec![];}
    let cites=Arr(samples.iter().map(|x|n(x.t.frame)).collect());
    let checksum=find_checksum(samples,len);
    let end=checksum.as_ref().map_or(len,|c|c.0);
    let mut out=Vec::new();let mut p=0;
    while p<end {
        let mut f=obj(vec![("offset",n(p)),("width",n(1)),("frames",cites.clone())]);
        let mut width=1usize;
        let (kind,extra)=if samples.iter().all(|x|x.t.data[p]==samples[0].t.data[p]) {
            ("constant",vec![("value",n(samples[0].t.data[p]))])
        }else if samples.len()>=MIN_FIT && samples.windows(2).all(|w|w[1].t.data[p]==w[0].t.data[p].wrapping_add(1)) {
            ("counter",vec![("step",n(1)),("modulus",n(256))])
        }else{
            // An on/off flag is the most specific reading of a byte. It is preferred over a wider
            // field, which would swallow the flag bit and leave it unexplained.
            let mut flag_field=None;
            for c in 0..samples[0].values.len(){if let Some(bits)=flags(samples,p,c){flag_field=Some((c,bits));break;}}
            if let Some((c,bits))=flag_field {
                let mask=bits.iter().fold(0u8,|a,b|a|(1u8<<*b));
                ("flag",vec![("component",n(c)),("bits",Arr(bits.iter().map(|b|n(*b)).collect())),("base",n(samples[0].t.data[p]&!mask)),("validation",s("clear for every zero observation, set for every non-zero one; every other bit in this byte is identical across samples"))])
            } else {
            // A field is as wide as the evidence requires. A wider exact fit is preferred only
            // when the extra bytes it covers actually vary; otherwise it would over-claim a
            // constant byte, and a narrow field plus a constant is the better description.
            let varies=|from:usize,to:usize|->bool{(from..to).any(|o|samples.iter().any(|x|x.t.data[p+o]!=samples[0].t.data[p+o]))};
            let mut wide:Option<(usize,bool,usize,f64,f64,&'static str)>=None;
            for w in [1usize,2,4]{
                if p+w>end{continue;}
                let mut hit=None;
                'fit:for be in [false,true]{for c in 0..samples[0].values.len(){
                    if let Some((a,b))=linear(samples,p,w,be,c){hit=Some(("value",be,c,a,b));break 'fit;}
                    if w<=2 {if let Some((a,b))=linear_signed(samples,p,w,be,c){hit=Some(("signed",be,c,a,b));break 'fit;}}
                }}
                if let Some((kind,be,c,a,b))=hit{
                    let take=match &wide{None=>true,Some((cw,..))=>varies(*cw,w)};
                    if take{wide=Some((w,be,c,a,b,kind));}
                }
            }
            let mut packed:Option<(usize,bool,usize,usize,usize,f64,f64)>=None;
            if wide.is_none(){
                for w in [1usize,2]{
                    if p+w>end{continue;}
                    let mut hit=None;
                    'bits:for be in [false,true]{
                        for off in 0..(w*8){for blen in 1..=(w*8-off){
                            if blen==w*8 && off==0{continue;}
                            for c in 0..samples[0].values.len(){
                                if let Some((a,b))=linear_bits(samples,p,w,be,off,blen,c){hit=Some((be,off,blen,c,a,b));break 'bits;}
                            }
                        }}
                    }
                    if let Some((be,off,blen,c,a,b))=hit{
                        let take=match &packed{None=>true,Some((cw,..))=>varies(*cw,w)};
                        if take{packed=Some((w,be,off,blen,c,a,b));}
                    }
                }
            }
            if let Some((w,be,c,a,b,kind))=wide{
                width=w;
                (kind,vec![("component",n(c)),("scale",n(a)),("bias",n(b)),("endian",s(if be{"big"}else{"little"})),("validation",s("all samples and leave-one-out fits"))])
            } else if let Some((w,be,off,blen,c,a,b))=packed{
                width=w;
                let keep=((1u64<<blen)-1)<<off;
                let base0=numeric(&samples[0].t.data,p,w,be)&!keep;
                let mut extra=vec![("component",n(c)),("scale",n(a)),("bias",n(b)),("endian",s(if be{"big"}else{"little"})),("bit_offset",n(off)),("bit_length",n(blen)),("validation",s("all samples and leave-one-out fits"))];
                if samples.iter().all(|x|numeric(&x.t.data,p,w,be)&!keep==base0){extra.push(("base",n(base0)));}
                else{extra.push(("base_varying",Bool(true)));extra.push(("note",s("other bit positions in this span vary across samples and are not explained by this field")));}
                ("bitfield",extra)
            } else {
                let mut table:BTreeMap<String,u8>=BTreeMap::new();let mut valid=samples.len()>=4;
                for x in samples {let key=format!("{:?}",x.values);if x.values.is_empty(){valid=false;}if let Some(v)=table.insert(key,x.t.data[p]){if v!=x.t.data[p]{valid=false;}}}
                if valid && table.len()>=3 && table.len()<samples.len(){
                    ("lookup",vec![("entries",Arr(table.into_iter().map(|(v,b)|obj(vec![("values",s(&v)),("byte",n(b))])).collect())),("validation",s("repeated observations; no interpolation"))])
                } else {
                    let mut step=None;
                    for c in 0..samples[0].values.len(){
                        for w in [2usize,1]{if p+w>end{continue;}
                            for be in [false,true]{if let Some(sp)=steps(samples,p,w,be,c){step=Some((w,be,c,sp));break;}}
                            if step.is_some(){break;}
                        }
                        if step.is_some(){break;}
                    }
                    if let Some((w,be,c,sp))=step{
                        width=w;
                        ("step",vec![("component",n(c)),("endian",s(if be{"big"}else{"little"})),
                            ("entries",Arr(sp.iter().map(|(lo,hi,raw)|obj(vec![("from",n(lo)),("to",n(hi)),("raw",n(*raw))])).collect())),
                            ("validation",s("ordered, non-overlapping observed ranges; a value between captured ranges takes the nearest lower step"))])
                    } else {("unknown",vec![])}
                }
            }
            }
        };
        if let Obj(o)=&mut f{o.insert("kind".into(),s(kind));o.insert("width".into(),n(width));for(k,v)in extra{o.insert(k.into(),v);}}
        out.push(f);p+=width;
    }
    if let Some((at,width,name,be,poly,initial,refl))=checksum{
        out.push(obj(vec![("kind",s("checksum")),("offset",n(at)),("width",n(width)),("algorithm",s(&name)),("endian",s(if be{"big"}else{"little"})),("polynomial",n(poly)),("initial",n(initial)),("reflected",Bool(refl)),("frames",cites)]));
    }
    out
}

/// Identical host-to-device messages on a steady rhythm, away from the labelled actions.
fn background_polls(transfers:&[Transfer])->Vec<usize>{
    let mut by_shape:BTreeMap<(u16,u16,u8,Vec<u8>),Vec<&Transfer>>=BTreeMap::new();
    for t in transfers.iter().filter(|t|is_submit(t)&&!t.data.is_empty()){by_shape.entry((t.bus,t.device,t.endpoint,t.data.clone())).or_default().push(t);}
    let mut out=Vec::new();
    for (_,group) in by_shape {
        if group.len()<8{continue;}
        let mut gaps:Vec<f64>=group.windows(2).map(|w|w[1].time-w[0].time).filter(|g|*g>0.0).collect();
        if gaps.is_empty(){continue;}
        gaps.sort_by(|a,b|a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let median=gaps[gaps.len()/2];
        if median<=0.0{continue;}
        let steady=gaps.iter().filter(|g|(**g-median).abs()<=median*0.35).count();
        if steady*100/gaps.len()>=70{for t in group{out.push(t.frame);}}
    }
    out
}

/// Device-initiated reports: IN transfers on a steady rhythm with no host message just before.
fn status_reports(transfers:&[Transfer])->Vec<usize>{
    let mut by_shape:BTreeMap<(u16,u16,u8,usize,u8),Vec<&Transfer>>=BTreeMap::new();
    for t in transfers.iter().filter(|t|is_reply(t)&&!t.data.is_empty()){by_shape.entry((t.bus,t.device,t.endpoint,t.data.len(),t.data[0])).or_default().push(t);}
    let mut out=Vec::new();
    for (_,group) in by_shape {
        if group.len()<8{continue;}
        let mut gaps:Vec<f64>=group.windows(2).map(|w|w[1].time-w[0].time).filter(|g|*g>0.0).collect();
        if gaps.is_empty(){continue;}
        gaps.sort_by(|a,b|a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let median=gaps[gaps.len()/2];
        if median<=0.0{continue;}
        let steady=gaps.iter().filter(|g|(**g-median).abs()<=median*0.35).count();
        if steady*100/gaps.len()<70{continue;}
        let unprompted=group.iter().filter(|t|!transfers.iter().any(|h|is_submit(h)&&h.bus==t.bus&&h.device==t.device&&h.frame<t.frame&&t.frame-h.frame<=3)).count();
        if unprompted*100/group.len()>=70{for t in group{out.push(t.frame);}}
    }
    out
}

fn analyze(a:&Json)->Result<Json>{
    let path=text(a,"path");let bytes=read(path)?;let transfers=capture(&bytes)?;
    let marks=if text(a,"marks").is_empty(){Arr(vec![])}else{read_json(text(a,"marks"))?};
    // Marks are applied in time order, not file order.
    let mut ordered:Vec<&Json>=arr(&marks).iter().collect();
    ordered.sort_by(|x,y|{
        let key=|m:&Json|->f64{match get(m,"timestamp"){Num(v)=>v.parse::<f64>().unwrap_or(0.0),_=>0.0}};
        key(x).partial_cmp(&key(y)).unwrap_or(std::cmp::Ordering::Equal)
    });
    let polls=background_polls(&transfers);
    let reports=status_reports(&transfers);
    let mut groups:BTreeMap<(String,u16,u16,u8,usize),Vec<Sample>>=BTreeMap::new();
    for t in &transfers{
        if t.data.is_empty() || t.status!=0 || (!is_submit(t) && !is_reply(t)){continue;}
        if polls.contains(&t.frame)||reports.contains(&t.frame){continue;}
        let mark=ordered.iter().filter(|m|{
            let frame=num(m,"frame");
            if frame>0{frame<=t.frame as u64}
            else{match get(m,"timestamp"){Num(x)=>x.parse::<f64>().is_ok_and(|v|v<=t.time),_=>false}}
        }).last().copied();
        if let Some(m)=mark {
            let action=text(m,"action");
            if !action.is_empty(){
                // A reply carries no labelled value of its own. Fitting reply bytes against the
                // command's mark values produced fields the device never sent, so a reply is
                // grouped on its own and inferred without a value component.
                let (label,observed)=if is_reply(t){(format!("{action} reply"),Vec::new())}else{(action.to_string(),values(get(m,"values"))?)};
                groups.entry((label,t.bus,t.device,t.endpoint,t.data.len())).or_default().push(Sample{t:t.clone(),values:observed});
            }
        }
    }
    let mut commands=Vec::new();
    let mut report=format!("# USB protocol evidence\n\nCapture: {path}\nSHA-256: {}\n\n",digest(&bytes));
    for ((name,bus,device,endpoint,len),samples) in groups {
        let fields=infer(&samples);
        report.push_str(&format!("## {name}, bus {bus} device {device}, endpoint 0x{endpoint:02x}, {len} bytes\n"));
        for f in &fields {report.push_str(&format!("- {}\n",f.string()));}
        commands.push(obj(vec![("action",s(&name)),("bus",n(bus)),("device",n(device)),("endpoint",n(endpoint)),("transfer_type",n(samples[0].t.kind)),("setup_hex",s(&hex(&samples[0].t.setup))),("length",n(len)),("fields",Arr(fields)),("samples",Arr(samples.iter().map(|x|obj(vec![("frame",n(x.t.frame)),("values",Arr(x.values.iter().map(|v|n(v)).collect())),("data_hex",s(&hex(&x.t.data)))])).collect()))]));
    }
    if !polls.is_empty(){report.push_str(&format!("\n## Background traffic (ignored)\n{} host-to-device messages on a steady rhythm were set aside before grouping.\n",polls.len()));}
    if !reports.is_empty(){report.push_str(&format!("\n## Status reports (sent by the device on its own)\n{} unprompted device reports were set aside before reply pairing.\n",reports.len()));}
    report.push_str("\n## Transfers\n");
    for t in &transfers{report.push_str(&format!("- frame {}: {}\n",t.frame,transfer_json(t).string()));}
    // URB pairing plus endpoint-and-delay pairing of a query with a device reply.
    let mut pairs=Vec::new();
    for t in transfers.iter().filter(|t|!t.complete){
        if let Some(reply)=transfers.iter().find(|r|r.complete && r.id==t.id && r.bus==t.bus && r.device==t.device && r.frame>t.frame){
            pairs.push(obj(vec![("pairing",s("urb")),("submit_frame",n(t.frame)),("completion_frame",n(reply.frame)),("status",n(reply.status)),("latency_seconds",n(reply.time-t.time))]));
        }
    }
    for t in transfers.iter().filter(|t|is_submit(t)){
        let candidate=transfers.iter().filter(|r|is_reply(r)&&r.bus==t.bus&&r.device==t.device&&r.frame>t.frame&&r.time-t.time<=1.0&&!reports.contains(&r.frame))
            .min_by(|x,y|(x.time-t.time).partial_cmp(&(y.time-t.time)).unwrap_or(std::cmp::Ordering::Equal));
        if let Some(reply)=candidate{
            pairs.push(obj(vec![("pairing",s("endpoint_delay")),("submit_frame",n(t.frame)),("submit_endpoint",n(t.endpoint)),("reply_frame",n(reply.frame)),("reply_endpoint",n(reply.endpoint)),("latency_seconds",n(reply.time-t.time))]));
        }
    }
    let report_path=text(a,"report");if !report_path.is_empty(){write(report_path,report.as_bytes())?;}
    let driver_path=text(a,"driver");if !driver_path.is_empty(){write(driver_path,driver(&commands).as_bytes())?;}
    Ok(obj(vec![("capture_sha256",s(&digest(&bytes))),("transfers",Arr(transfers.iter().map(transfer_json).collect())),("urb_pairs",Arr(pairs)),("background_frames",Arr(polls.iter().map(|f|n(*f)).collect())),("status_report_frames",Arr(reports.iter().map(|f|n(*f)).collect())),("commands",Arr(commands)),("report_path",s(report_path)),("report",s(&report)),("rust_driver_path",s(driver_path))]))
}

fn driver(commands:&[Json])->String{
    let mut src=String::from("// Generated from observed USB transfers. Compile: rustc --edition 2021 driver.rs\nuse std::io::{Read,Write};\n");
    src.push_str("fn span(p:&[u8],at:usize,width:usize,be:bool)->u64{let mut v=0u64;for i in 0..width{v|=(p[at+i] as u64)<<((if be{width-1-i}else{i})*8);}v}\n");
    src.push_str("fn put(p:&mut [u8],at:usize,width:usize,be:bool,v:u64){for i in 0..width{let s=if be{width-1-i}else{i};p[at+i]=(v>>(s*8)) as u8;}}\n");
    src.push_str("fn crc16(b:&[u8],poly:u16,initial:u16,reflected:bool)->u16{let mut c=initial;for &v in b{if reflected{c^=v as u16;for _ in 0..8{c=if c&1!=0{(c>>1)^poly}else{c>>1};}}else{c^=(v as u16)<<8;for _ in 0..8{c=if c&0x8000!=0{(c<<1)^poly}else{c<<1};}}}c}\n");
    src.push_str("fn crc8(b:&[u8],poly:u8,initial:u8,reflected:bool)->u8{let mut c=initial;for &v in b{if reflected{c^=v;for _ in 0..8{c=if c&1!=0{(c>>1)^poly}else{c>>1};}}else{c^=v;for _ in 0..8{c=if c&0x80!=0{(c<<1)^poly}else{c<<1};}}}c}\n");
    src.push_str("fn packet(action:&str, values:&[f64], counter:u8)->Result<(u8,Vec<u8>),String>{ match action {\n");
    for c in commands {
        src.push_str(&format!("{:?} => {{ let mut p=vec![0u8;{}];\n",text(c,"action"),num(c,"length")));
        for f in arr(get(c,"fields")){
            let at=num(f,"offset");let width=num(f,"width");let be=text(f,"endian")=="big";
            match text(f,"kind"){
                "constant"=>src.push_str(&format!("p[{at}]={};\n",num(f,"value"))),
                "counter"=>src.push_str(&format!("p[{at}]=counter;\n")),
                "value"=>{let component=num(f,"component");src.push_str(&format!("let v=(*values.get({component}).ok_or(\"Missing value component\")?*{}f64+{}f64).round(); if !v.is_finite() || v<0.0 || v>{}f64 {{return Err(\"Value outside inferred field width\".into());}} put(&mut p,{at},{width},{be},v as u64);\n",get(f,"scale").string(),get(f,"bias").string(),if width>=8{u64::MAX as f64}else{((1u128<<(width*8))-1) as f64}));},
                "signed"=>{let component=num(f,"component");src.push_str(&format!("let v=(*values.get({component}).ok_or(\"Missing value component\")?*{}f64+{}f64).round(); if !v.is_finite() {{return Err(\"Value is not finite\".into());}} let lo={}i64; let hi={}i64; let v=v as i64; if v<lo || v>hi {{return Err(\"Value outside inferred signed field width\".into());}} put(&mut p,{at},{width},{be},(v as u64) & {}u64);\n",get(f,"scale").string(),get(f,"bias").string(),-(1i64<<(width*8-1)),(1i64<<(width*8-1))-1,if width>=8{u64::MAX}else{(1u64<<(width*8))-1}));},
                "bitfield"=>{let component=num(f,"component");let off=num(f,"bit_offset");let blen=num(f,"bit_length");
                    if get(f,"base_varying")==&Bool(true){
                        src.push_str("return Err(\"Packet contains bit positions that vary across the capture and are not explained\".into());\n");
                    }else{
                        src.push_str(&format!("put(&mut p,{at},{width},{be},{}u64);\n",num(f,"base")));
                        src.push_str(&format!("let v=(*values.get({component}).ok_or(\"Missing value component\")?*{}f64+{}f64).round(); if !v.is_finite() || v<0.0 || v>{}f64 {{return Err(\"Value outside inferred bitfield width\".into());}} let cur=span(&p,{at},{width},{be}); let keep=if {blen}>=64{{u64::MAX}}else{{((1u64<<{blen})-1)<<{off}}}; put(&mut p,{at},{width},{be},(cur & !keep) | (((v as u64) & ((1u64<<{blen})-1))<<{off}));\n",get(f,"scale").string(),get(f,"bias").string(),((1u128<<blen)-1) as f64));
                    }},
                "lookup"=>{src.push_str(&format!("p[{at}]=match format!(\"{{:?}}\",values).as_str() {{\n"));for entry in arr(get(f,"entries")){src.push_str(&format!("{:?}=>{},\n",text(entry,"values"),num(entry,"byte")));}src.push_str("_=>return Err(\"Unobserved lookup value\".into())};\n");},
                "step"=>{let component=num(f,"component");
                    src.push_str(&format!("let sv=*values.get({component}).ok_or(\"Missing value component\")?; let raw: u64 = if false {{0}} else {{\n"));
                    let entries=arr(get(f,"entries"));
                    for (i,e) in entries.iter().enumerate(){
                        let lo=get(e,"from").string();
                        if i==0{src.push_str(&format!("if sv < {lo}f64 {{ {}u64 }} else ",num(e,"raw")));}
                        else if i==entries.len()-1{src.push_str(&format!("{{ {}u64 }}\n",num(e,"raw")));}
                        else{src.push_str(&format!("if sv < {lo}f64 {{ {}u64 }} else ",num(e,"raw")));}
                    }
                    src.push_str("}; put(&mut p,");
                    src.push_str(&format!("{at},{width},{be},raw);\n"));}
                "flag"=>{let component=num(f,"component");
                    src.push_str(&format!("p[{at}]={}u8;\n",num(f,"base")));
                    for b in arr(get(f,"bits")){let bit=match b{Num(x)|Str(x)=>x.parse::<u64>().unwrap_or(0),_=>0};
                        src.push_str(&format!("if *values.get({component}).unwrap_or(&0.0) != 0.0 {{ p[{at}] |= 1u8<<{bit}; }} else {{ p[{at}] &= !(1u8<<{bit}); }}\n"));}},
                "checksum"=>{
                    let algo=text(f,"algorithm");
                    match algo {
                        "sum8"=>src.push_str(&format!("p[{at}]=p[..{at}].iter().fold(0u8,|a,b|a.wrapping_add(*b));\n")),
                        "neg_sum8"=>src.push_str(&format!("p[{at}]=p[..{at}].iter().fold(0u8,|a,b|a.wrapping_add(*b)).wrapping_neg();\n")),
                        "inv_sum8"=>src.push_str(&format!("p[{at}]=!p[..{at}].iter().fold(0u8,|a,b|a.wrapping_add(*b));\n")),
                        "xor8"=>src.push_str(&format!("p[{at}]=p[..{at}].iter().fold(0u8,|a,b|a^b);\n")),
                        "sum16"=>src.push_str(&format!("put(&mut p,{at},2,{be},p[..{at}].iter().fold(0u16,|a,b|a.wrapping_add(*b as u16)) as u64);\n")),
                        "crc8"|"crc8_maxim"=>src.push_str(&format!("p[{at}]=crc8(&p[..{at}],{}u8,{}u8,{});\n",num(f,"polynomial"),num(f,"initial"),get(f,"reflected")==&Bool(true))),
                        _=>{src.push_str(&format!("let c=crc16(&p[..{at}],{}u16,{}u16,{}); put(&mut p,{at},2,{be},c as u64);\n",num(f,"polynomial"),num(f,"initial"),get(f,"reflected")==&Bool(true)));}
                    }
                }
                _=>src.push_str("return Err(\"Cannot generate a packet containing an unresolved field\".into());\n"),
            }
        }
        src.push_str(&format!("Ok(({},p)) }},\n",num(c,"endpoint")));
    }
    src.push_str("_=>Err(\"Unknown action\".into())}}\n");
    src.push_str("fn transfer_metadata(action:&str)->(u8,Vec<u8>){match action{\n");
    for c in commands {src.push_str(&format!("{:?}=>({},vec!{:?}),\n",text(c,"action"),num(c,"transfer_type"),unhex(text(c,"setup_hex")).unwrap_or_default()));}
    src.push_str("_=>(1,vec![])}}\n");
    src.push_str(include_str!("usb_driver_runtime.rs"));src
}

fn hid(bytes:&[u8])->Result<Json>{
    let(mut p,mut page,mut size,mut count,mut id,mut min,mut max)=(0,0u32,0u32,0u32,0u32,0i64,0i64);
    let mut stack=Vec::new();let mut usages=Vec::new();let mut offsets:BTreeMap<(u32,u8),u32>=BTreeMap::new();let mut rows=Vec::new();let mut depth=0;
    while p<bytes.len(){let at=p;let prefix=bytes[p];p+=1;
        if prefix==0xfe{let len=*bytes.get(p).ok_or("Truncated HID long item")? as usize;p+=2;if p+len>bytes.len(){return Err("Truncated HID long data".into());}rows.push(obj(vec![("descriptor_offset",n(at)),("long_item_hex",s(&hex(&bytes[p..p+len])))]));p+=len;continue;}
        let len=match prefix&3{3=>4,n=>n as usize};let data=bytes.get(p..p+len).ok_or("Truncated HID item")?;p+=len;
        let mut v=0u32;for(i,b)in data.iter().enumerate(){v|=(*b as u32)<<(i*8);}let signed=if len==0{0}else{((v as i32)<<(32-len*8)>>(32-len*8)) as i64};
        match ((prefix>>2)&3,prefix>>4){
            (1,0)=>page=v,(1,1)=>min=signed,(1,2)=>max=if min<0{signed}else{v as i64},(1,7)=>size=v,(1,8)=>{if v==0{return Err("HID report ID zero is reserved".into());}id=v;},(1,9)=>count=v,
            (1,10)=>stack.push((page,size,count,id,min,max)),(1,11)=>{(page,size,count,id,min,max)=stack.pop().ok_or("HID global stack underflow")?;},
            (2,0)|(2,1)|(2,2)=>usages.push(obj(vec![("tag",n(prefix>>4)),("usage_page",n(page)),("usage",n(v))])),
            (0,10)=>{depth+=1;usages.clear();},(0,12)=>{depth-=1;if depth<0{return Err("HID collection underflow".into());}},
            (0,tag @ (8|9|11))=>{let offset=offsets.entry((id,tag)).or_insert(if id==0{0}else{8});let bits=size.checked_mul(count).ok_or("HID bit count overflow")?;
                rows.push(obj(vec![("descriptor_offset",n(at)),("report_id",n(id)),("direction",s(match tag{8=>"input",9=>"output",_=>"feature"})),("bit_offset",n(*offset)),("size_bits",n(size)),("count",n(count)),("flags",n(v)),("logical_min",n(min)),("logical_max",n(max)),("usages",Arr(usages.clone()))]));*offset=offset.checked_add(bits).ok_or("HID report length overflow")?;usages.clear();},_=>{}
        }
    }
    Ok(obj(vec![("items",Arr(rows)),("open_collections",n(depth)),("descriptor_sha256",s(&digest(bytes)))]))
}

pub fn run(name:&str,a:&Json)->Result<Json>{match name{
    "usb_analyze"=>analyze(a),
    "usb_hid"=>{let bytes=if text(a,"hex").is_empty(){read(text(a,"path"))?}else{unhex(text(a,"hex"))?};
        if bytes.starts_with(&[0x0a,0x0d,0x0d,0x0a]) || bytes.starts_with(&[0xd4,0xc3,0xb2,0xa1]) || bytes.starts_with(&[0xa1,0xb2,0xc3,0xd4]) || bytes.starts_with(&[0x4d,0x3c,0xb2,0xa1]) {
            let transfers=capture(&bytes)?;let mut descriptors=Vec::new();
            for t in &transfers{if t.setup.len()==8 && t.setup[1]==6 && t.setup[2]==0x22 {if let Some(reply)=transfers.iter().find(|r|r.id==t.id && r.complete && r.status==0 && !r.data.is_empty()){descriptors.push(obj(vec![("setup_frame",n(t.frame)),("descriptor_frame",n(reply.frame)),("decode",hid(&reply.data)?)]));}}}
            Ok(obj(vec![("descriptors",Arr(descriptors))]))
        }else{hid(&bytes)}},
    "usb_mark"=>{let path=text(a,"path");let mut marks=if Path::new(path).exists(){read_json(path)?}else{Arr(vec![])};
        let mark=obj(vec![("action",s(text(a,"action"))),("values",get(a,"values").clone()),("frame",get(a,"frame").clone()),("timestamp",if get(a,"timestamp")==&Null{n(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e|e.to_string())?.as_secs_f64())}else{get(a,"timestamp").clone()})]);
        if text(a,"action").is_empty(){return Err("Action label is required".into());}
        // A mark that carries values must be readable now, not only when it is later applied.
        values(get(a,"values"))?;
        if let Arr(rows)=&mut marks{rows.push(mark.clone());}else{return Err("Marks must be a JSON array".into());}write(path,marks.string())?;Ok(mark)},
    "usb_capture"=>{
        let output=text(a,"path");let source=text(a,"source");if output.is_empty()||source.is_empty(){return Err("Capture needs path and source (USBPcap interface or usbmon interface)".into());}
        let duration=num(a,"seconds");if duration==0{return Err("Capture needs a positive seconds duration".into());}
        let backend=if text(a,"backend").is_empty(){"dumpcap"}else{text(a,"backend")};
        let result=if backend.to_ascii_lowercase().contains("usbpcap") {
            let mut child=Command::new(backend).args(["-d",source,"-o",output]).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().map_err(|e|format!("USBPcap backend: {e}"))?;
            std::thread::sleep(std::time::Duration::from_secs(duration));if child.try_wait().map_err(|e|e.to_string())?.is_none(){child.kill().map_err(|e|e.to_string())?;}child.wait_with_output().map_err(|e|e.to_string())?
        }else{Command::new(backend).args(["-i",source,"-a",&format!("duration:{duration}"),"-w",output]).output().map_err(|e|format!("USB capture backend {backend}: {e}"))?};
        let decoded=if Path::new(output).exists(){capture(&read(output)?).map(|t|n(t.len()))}else{Err("Backend produced no capture".into())};
        Ok(obj(vec![("exit_code",n(result.status.code().unwrap_or(-1))),("stderr",s(&String::from_utf8_lossy(&result.stderr))),("path",s(output)),("usb_frame_count",decoded.clone().unwrap_or(Null)),("decode_error",s(&decoded.err().unwrap_or_default()))]))
    },
    "usb_driver_lookup"=>{
        let vid=text(a,"vid").trim_start_matches("0x").to_ascii_lowercase();let pid=text(a,"pid").trim_start_matches("0x").to_ascii_lowercase();
        if vid.len()!=4||pid.len()!=4||u16::from_str_radix(&vid,16).is_err()||u16::from_str_radix(&pid,16).is_err(){return Err("vid and pid must each contain four hex digits".into());}
        if text(a,"path").is_empty(){return Err("usb_driver_lookup: set path to the existing driver checkout directory to search for the ID pair".into());}
        let root=Path::new(text(a,"path"));let mut matches=Vec::new();
        for path in files(root)? {let bytes=read(&path)?;let Ok(body)=std::str::from_utf8(&bytes)else{continue;};let lines:Vec<_>=body.lines().collect();
            for(i,line)in lines.iter().enumerate(){let lower=line.to_ascii_lowercase();if !lower.contains(&vid){continue;}let end=(i+4).min(lines.len());let context=lines[i..end].join("\n");if context.to_ascii_lowercase().contains(&pid){matches.push(obj(vec![("file",s(&path.to_string_lossy())),("line",n(i+1)),("source_sha256",s(&digest(&bytes))),("evidence",s(&context)),("source_origin",s(text(a,"source_origin")))]));}}
        }
        Ok(obj(vec![("vid_pid",s(&format!("{vid}:{pid}"))),("matches",Arr(matches)),("interpretation",s("Source ID correspondence is evidence of an existing driver, not proof of compatibility with this unit."))]))
    },
    "usb_replay"=>{
        let driver=text(a,"driver_binary");
        if driver.is_empty(){return Err("usb_replay needs driver_binary, the compiled generated Rust driver".into());}
        let mode=match text(a,"transport"){m if m=="usb"||m=="fixture"=>m.to_string(),_=>if text(a,"vid_pid").is_empty(){"fixture".to_string()}else{"usb".to_string()}};
        let mut cmd=Command::new(driver);cmd.arg(text(a,"action")).arg(text(a,"values")).arg(num(a,"counter").to_string());
        if mode=="fixture"{cmd.arg("--fixture").arg(text(a,"target"));}else{cmd.arg("--usb").arg(text(a,"vid_pid")).arg(num(a,"interface").to_string());}
        if !text(a,"expect_hex").is_empty(){cmd.arg("--expect").arg(text(a,"expect_hex"));}
        if num(a,"read_endpoint")>0{cmd.arg("--read-endpoint").arg(num(a,"read_endpoint").to_string());}
        let out=cmd.output().map_err(|e|format!("Rust driver: {e}"))?;
        Ok(obj(vec![("transport",s(&mode)),("target",s(text(a,"target"))),("success",Bool(out.status.success())),("exit_code",n(out.status.code().unwrap_or(-1))),("stdout",s(&String::from_utf8_lossy(&out.stdout))),("stderr",s(&String::from_utf8_lossy(&out.stderr)))]))
    },_=>Err("Unknown USB operation".into())}}
