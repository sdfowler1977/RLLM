#[derive(Clone, Copy)]
pub(super) enum Flow {
    Call(Option<u64>),
    Jump { target: Option<u64>, conditional: bool },
    Return,
    Terminal,
    Other,
}

pub(super) struct Instruction {
    pub(super) length: usize,
    pub(super) mnemonic: String,
    pub(super) text: String,
    pub(super) target: Option<u64>,
    pub(super) flow: Flow,
}

pub(super) fn decode(architecture: &str, bits: u8, little: bool, bytes: &[u8], address: u64) -> Result<Instruction, String> {
    if architecture.starts_with("arm") && !architecture.contains("64") {
        decode_arm32(little, bytes, address)
    } else if architecture == "riscv" || architecture.starts_with("riscv-") {
        decode_riscv(bits, little, bytes, address)
    } else {
        Err(format!("no native decoder is available for {architecture}"))
    }
}

fn decode_arm32(little: bool, bytes: &[u8], address: u64) -> Result<Instruction, String> {
    if bytes.len() < 4 { return Err("truncated ARM instruction".into()); }
    let word = read_u32(&bytes[..4], little);
    let cond = ((word >> 28) & 0xf) as u8;
    let cond_name = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "", ""][cond as usize];

    if word & 0xfe00_0000 == 0xfa00_0000 {
        let encoded = ((word & 0x00ff_ffff) << 2) | (((word >> 24) & 1) << 1);
        let displacement = sign_extend(encoded as u64, 26);
        let target = address.wrapping_add(8).wrapping_add(displacement as u64);
        return Ok(Instruction { length: 4, mnemonic: "blx".into(), text: format!("blx 0x{target:x}"), target: Some(target), flow: Flow::Call(Some(target)) });
    }
    if word & 0x0e00_0000 == 0x0a00_0000 {
        let displacement = sign_extend((word & 0x00ff_ffff) as u64, 24) << 2;
        let target = address.wrapping_add(8).wrapping_add(displacement as u64);
        let link = word & (1 << 24) != 0;
        let mnemonic = format!("{}{}", if link { "bl" } else { "b" }, cond_name);
        let flow = if link { Flow::Call(Some(target)) } else { Flow::Jump { target: Some(target), conditional: cond != 14 } };
        return Ok(Instruction { length: 4, text: format!("{mnemonic} 0x{target:x}"), mnemonic, target: Some(target), flow });
    }
    if word & 0x0fff_fff0 == 0x012f_ff10 || word & 0x0fff_fff0 == 0x012f_ff30 {
        let link = word & 0x20 != 0;
        let register = word & 0xf;
        let mnemonic = if link { "blx" } else { "bx" };
        let text = format!("{mnemonic} r{register}");
        let flow = if link { Flow::Call(None) } else if register == 14 { Flow::Return } else { Flow::Jump { target: None, conditional: false } };
        return Ok(Instruction { length: 4, mnemonic: mnemonic.into(), text, target: None, flow });
    }
    if word & 0x0e00_0000 == 0x0800_0000 {
        let pre = word & (1 << 24) != 0;
        let up = word & (1 << 23) != 0;
        let writeback = word & (1 << 21) != 0;
        let load = word & (1 << 20) != 0;
        let base = (word >> 16) & 0xf;
        let registers = word as u16;
        let names = (0..16).filter(|register| registers & (1 << register) != 0)
            .map(|register| match register { 13 => "sp".to_string(), 14 => "lr".to_string(), 15 => "pc".to_string(), _ => format!("r{register}") })
            .collect::<Vec<_>>();
        let list = format!("{{{}}}", names.join(", "));
        let is_push = !load && pre && !up && writeback && base == 13;
        let is_pop = load && !pre && up && writeback && base == 13;
        let mnemonic = if is_push { format!("push{cond_name}") }
            else if is_pop { format!("pop{cond_name}") }
            else {
                let mode = match (pre,up) { (false,true)=>"ia",(false,false)=>"da",(true,true)=>"ib",(true,false)=>"db" };
                format!("{}{}{}",if load {"ldm"} else {"stm"},mode,cond_name)
            };
        let base_name = match base { 13 => "sp".to_string(), 14 => "lr".to_string(), 15 => "pc".to_string(), _ => format!("r{base}") };
        let text = if is_push || is_pop { format!("{mnemonic} {list}") }
            else { format!("{mnemonic} {base_name}{}, {list}",if writeback {"!"} else {""}) };
        let flow = if load && registers & (1 << 15) != 0 {
            if base == 13 { Flow::Return } else { Flow::Jump { target: None, conditional: cond != 14 } }
        } else { Flow::Other };
        return Ok(Instruction { length: 4, mnemonic, text, target: None, flow });
    }

    let data_processing = word & 0x0c00_0000 == 0 && word & (1 << 25) == 0 && word & 0x0000_0ff0 == 0;
    if data_processing {
        let opcode = ((word >> 21) & 0xf) as usize;
        let names = ["and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq", "cmp", "cmn", "orr", "mov", "bic", "mvn"];
        let set_flags = word & (1 << 20) != 0;
        let rn = (word >> 16) & 0xf;
        let rd = (word >> 12) & 0xf;
        let rm = word & 0xf;
        let mut mnemonic = names[opcode].to_string();
        mnemonic.push_str(cond_name);
        if set_flags && !matches!(opcode, 8..=11) { mnemonic.push('s'); }
        let text = if matches!(opcode, 8..=11) { format!("{mnemonic} r{rn}, r{rm}") }
            else if opcode == 13 || opcode == 15 { format!("{mnemonic} r{rd}, r{rm}") }
            else { format!("{mnemonic} r{rd}, r{rn}, r{rm}") };
        let flow = if rd == 15 && opcode == 13 && rm == 14 { Flow::Return } else { Flow::Other };
        return Ok(Instruction { length: 4, mnemonic, text, target: None, flow });
    }

    Ok(Instruction { length: 4, mnemonic: ".word".into(), text: format!(".word 0x{word:08x}"), target: None, flow: Flow::Other })
}

fn decode_riscv(bits: u8, little: bool, bytes: &[u8], address: u64) -> Result<Instruction, String> {
    if bytes.len() < 2 { return Err("truncated RISC-V instruction".into()); }
    let half = read_u16(&bytes[..2], little);
    if half & 3 != 3 { return decode_riscv_compressed(bits, half, address); }
    if bytes.len() < 4 { return Err("truncated RISC-V instruction".into()); }
    let word = read_u32(&bytes[..4], little);
    let opcode = word & 0x7f;
    let rd = (word >> 7) & 0x1f;
    let funct3 = (word >> 12) & 7;
    let rs1 = (word >> 15) & 0x1f;
    let rs2 = (word >> 20) & 0x1f;
    let mut target = None;
    let mut flow = Flow::Other;
    let mnemonic: String;
    let text: String;
    match opcode {
        0x6f => {
            let immediate = (((word >> 31) & 1) << 20) | (((word >> 21) & 0x3ff) << 1) | (((word >> 20) & 1) << 11) | (((word >> 12) & 0xff) << 12);
            let dest = address.wrapping_add(sign_extend(immediate as u64, 21) as u64);
            target = Some(dest);
            mnemonic = "jal".into();
            text = format!("jal {}, 0x{dest:x}", riscv_reg(rd));
            flow = if rd == 1 || rd == 5 { Flow::Call(target) } else { Flow::Jump { target, conditional: false } };
        }
        0x67 => {
            let immediate = sign_extend((word >> 20) as u64, 12);
            mnemonic = "jalr".into();
            if rd == 0 && rs1 == 1 && immediate == 0 {
                text = "ret".into(); flow = Flow::Return;
            } else {
                text = if rd==1 {format!("jalr {}({})",riscv_hex(immediate),riscv_reg(rs1))}
                    else {format!("jalr {}, {}({})",riscv_reg(rd),riscv_hex(immediate),riscv_reg(rs1))};
                flow = if rd == 1 || rd == 5 { Flow::Call(None) } else { Flow::Jump { target: None, conditional: false } };
            }
        }
        0x63 => {
            let immediate = (((word >> 31) & 1) << 12) | (((word >> 25) & 0x3f) << 5) | (((word >> 8) & 0xf) << 1) | (((word >> 7) & 1) << 11);
            let dest = address.wrapping_add(sign_extend(immediate as u64, 13) as u64);
            let name = match funct3 { 0 => "beq", 1 => "bne", 4 => "blt", 5 => "bge", 6 => "bltu", 7 => "bgeu", _ => ".4byte" };
            mnemonic = name.into(); target = Some(dest);
            text = if name == ".4byte" { format!(".4byte 0x{word:08x}") } else { format!("{name} {}, {}, 0x{dest:x}",riscv_reg(rs1),riscv_reg(rs2)) };
            if name != ".4byte" { flow = Flow::Jump { target, conditional: true }; }
        }
        0x13 => {
            let immediate = if matches!(funct3, 1 | 5) { ((word >> 20) & if bits==64 {0x3f} else {0x1f}) as i64 } else { sign_extend((word >> 20) as u64, 12) };
            let name = match funct3 { 0 => "addi", 2 => "slti", 3 => "sltiu", 4 => "xori", 6 => "ori", 7 => "andi", 1 => "slli", 5 if word & (1 << 30) == 0 => "srli", 5 => "srai", _ => ".4byte" };
            if name == ".4byte" {
                mnemonic = name.into();
                text = format!(".4byte 0x{word:08x}");
            } else if name == "xori" && immediate == -1 {
                mnemonic = "not".into();
                text = format!("not {}, {}", riscv_reg(rd), riscv_reg(rs1));
            } else {
                mnemonic = name.into();
                text = format!("{name} {}, {}, {}",riscv_reg(rd),riscv_reg(rs1),if matches!(funct3,1|5){riscv_unsigned_hex(immediate as u32)}else{riscv_hex(immediate)});
            }
        }
        0x37 | 0x17 => {
            let name = if opcode == 0x37 { "lui" } else { "auipc" };
            mnemonic = name.into(); text = format!("{name} {}, {}", riscv_reg(rd), riscv_unsigned_hex(word & 0xffff_f000));
        }
        0x03 | 0x23 => {
            let (name, store) = match (opcode, funct3) {
                (0x03,0)=> ("lb",false),(0x03,1)=>("lh",false),(0x03,2)=>("lw",false),(0x03,3) if bits==64=>("ld",false),(0x03,4)=>("lbu",false),(0x03,5)=>("lhu",false),(0x03,6) if bits==64=>("lwu",false),
                (0x23,0)=>("sb",true),(0x23,1)=>("sh",true),(0x23,2)=>("sw",true),(0x23,3) if bits==64=>("sd",true),_=>(".4byte",false)
            };
            mnemonic = name.into();
            if name == ".4byte" { text = format!(".4byte 0x{word:08x}"); }
            else {
                let immediate = if store { sign_extend((((word >> 25) << 5) | ((word >> 7) & 0x1f)) as u64, 12) } else { sign_extend((word >> 20) as u64, 12) };
                text = if store { format!("{name} {}, {}({})",riscv_reg(rs2),riscv_hex(immediate),riscv_reg(rs1)) } else { format!("{name} {}, {}({})",riscv_reg(rd),riscv_hex(immediate),riscv_reg(rs1)) };
            }
        }
        0x33 => {
            let name = match (word >> 25,funct3) {
                (0,0)=>"add",(0x20,0)=>"sub",(0,1)=>"sll",(0,2)=>"slt",(0,3)=>"sltu",(0,4)=>"xor",(0,5)=>"srl",(0x20,5)=>"sra",(0,6)=>"or",(0,7)=>"and",
                (1,0)=>"mul",(1,1)=>"mulh",(1,2)=>"mulhsu",(1,3)=>"mulhu",(1,4)=>"div",(1,5)=>"divu",(1,6)=>"rem",(1,7)=>"remu",_=>".4byte"
            };
            mnemonic = name.into(); text = if name==".4byte" { format!(".4byte 0x{word:08x}") } else { format!("{name} {}, {}, {}",riscv_reg(rd),riscv_reg(rs1),riscv_reg(rs2)) };
        }
        0x73 if word == 0x0000_0073 => { mnemonic="ecall".into(); text="ecall".into(); flow=Flow::Terminal; }
        0x73 if word == 0x0010_0073 => { mnemonic="ebreak".into(); text="ebreak".into(); flow=Flow::Terminal; }
        _ => { mnemonic=".4byte".into(); text=format!(".4byte 0x{word:08x}"); }
    }
    Ok(Instruction { length: 4, mnemonic, text, target, flow })
}

fn decode_riscv_compressed(bits: u8, half: u16, address: u64) -> Result<Instruction, String> {
    let quadrant = half & 3;
    let funct3 = (half >> 13) & 7;
    let mut target = None;
    let mut flow = Flow::Other;
    let (mnemonic, text) = match (quadrant, funct3) {
        (0,0) => {
            let rd=8+((half>>2)&7);
            let immediate=(((half as u32>>7)&0xf)<<6)|(((half as u32>>11)&3)<<4)|(((half as u32>>5)&1)<<3)|(((half as u32>>6)&1)<<2);
            if immediate==0 {(".2byte".into(),format!(".2byte 0x{half:04x}"))}
            else {("addi".into(),format!("addi {}, sp, {}",riscv_reg(rd.into()),riscv_unsigned_hex(immediate)))}
        }
        (0,2)|(0,3)|(0,6)|(0,7) => {
            let wide=funct3==3||funct3==7;
            if wide&&bits!=64 {(".2byte".into(),format!(".2byte 0x{half:04x}"))}
            else {
                let load=funct3==2||funct3==3;
                let rd=if load {8+((half>>2)&7)} else {8+((half>>2)&7)};
                let base=8+((half>>7)&7);
                let immediate=if wide {(((half as u32>>5)&3)<<6)|(((half as u32>>10)&7)<<3)}
                    else {(((half as u32>>5)&1)<<6)|(((half as u32>>10)&7)<<3)|(((half as u32>>6)&1)<<2)};
                let name=if load {if wide{"ld"}else{"lw"}}else if wide{"sd"}else{"sw"};
                let register=if load {rd}else{8+((half>>2)&7)};
                (name.into(),format!("{name} {}, {}({})",riscv_reg(register.into()),riscv_unsigned_hex(immediate),riscv_reg(base.into())))
            }
        }
        (1,0) => {
            let rd=(half>>7)&0x1f;
            let immediate=sign_extend(((((half as u32>>12)&1)<<5)|((half as u32>>2)&0x1f)) as u64,6);
            if rd==0&&immediate==0 {("nop".into(),"nop".into())}
            else if rd==0 {(".2byte".into(),format!(".2byte 0x{half:04x}"))}
            else {("addi".into(),format!("addi {}, {}, {}",riscv_reg(rd.into()),riscv_reg(rd.into()),riscv_hex(immediate)))}
        }
        (1,1) if bits==64 => {
            let rd=(half>>7)&0x1f;
            let immediate=sign_extend(((((half as u32>>12)&1)<<5)|((half as u32>>2)&0x1f)) as u64,6);
            if rd==0 {(".2byte".into(),format!(".2byte 0x{half:04x}"))}
            else {("addiw".into(),format!("addiw {}, {}, {}",riscv_reg(rd.into()),riscv_reg(rd.into()),riscv_hex(immediate)))}
        }
        _ if (quadrant==1 && funct3==1 && bits==32) || (quadrant==1 && funct3==5) => {
            let encoded = (((half as u32 >> 12) & 1) << 11) | (((half as u32 >> 11) & 1) << 4) | (((half as u32 >> 9) & 3) << 8) | (((half as u32 >> 8) & 1) << 10) | (((half as u32 >> 7) & 1) << 6) | (((half as u32 >> 6) & 1) << 7) | (((half as u32 >> 3) & 7) << 1) | (((half as u32 >> 2) & 1) << 5);
            let dest = address.wrapping_add(sign_extend(encoded as u64, 12) as u64);
            target=Some(dest); let name=if funct3==1 {"jal"}else{"j"};
            flow=if funct3==1 {Flow::Call(target)} else {Flow::Jump{target,conditional:false}};
            (name.to_string(),format!("{name} 0x{dest:x}"))
        }
        (1,2) => {
            let rd=(half>>7)&0x1f;
            let immediate=sign_extend(((((half as u32>>12)&1)<<5)|((half as u32>>2)&0x1f)) as u64,6);
            if rd==0 {(".2byte".into(),format!(".2byte 0x{half:04x}"))}
            else {("li".into(),format!("li {}, {}",riscv_reg(rd.into()),riscv_hex(immediate)))}
        }
        (1,3) => {
            let rd=(half>>7)&0x1f;
            if rd==2 {
                let encoded=(((half as u32>>12)&1)<<9)|(((half as u32>>6)&1)<<4)|(((half as u32>>5)&1)<<6)|(((half as u32>>3)&3)<<7)|(((half as u32>>2)&1)<<5);
                let immediate=sign_extend(encoded as u64,10);
                if immediate==0 {(".2byte".into(),format!(".2byte 0x{half:04x}"))}
                else {("addi".into(),format!("addi sp, sp, {}",riscv_hex(immediate)))}
            } else if rd==0||bits==32 {
                (".2byte".into(),format!(".2byte 0x{half:04x}"))
            } else {
                let immediate=sign_extend(((((half as u32>>12)&1)<<5)|((half as u32>>2)&0x1f)) as u64,6)<<12;
                if immediate==0 {(".2byte".into(),format!(".2byte 0x{half:04x}"))}
                else {("lui".into(),format!("lui {}, {}",riscv_reg(rd.into()),riscv_hex(immediate)))}
            }
        }
        (1,4) => {
            let rd=8+((half>>7)&7);
            let rs2=8+((half>>2)&7);
            let subop=(half>>10)&3;
            let immediate=sign_extend(((((half as u32>>12)&1)<<5)|((half as u32>>2)&0x1f)) as u64,6);
            match subop {
                0|1 => {
                    let shift=(((half>>12)&1)<<5)|((half>>2)&0x1f);
                    let name=if subop==0 {"srli"}else{"srai"};
                    if bits==32&&shift&0x20!=0 {(".2byte".into(),format!(".2byte 0x{half:04x}"))}
                    else {(name.into(),format!("{name} {}, {}",riscv_reg(rd.into()),riscv_unsigned_hex(shift.into())))}
                }
                2 => ("andi".into(),format!("andi {}, {}, {}",riscv_reg(rd.into()),riscv_reg(rd.into()),riscv_hex(immediate))),
                _ => {
                    let operation=(half>>5)&3;
                    let high=half&(1<<12)!=0;
                    let name=if !high {match operation{0=>"sub",1=>"xor",2=>"or",_=>"and"}}else if bits==64{match operation{0=>"subw",1=>"addw",_=>".2byte"}}else{".2byte"};
                    if name==".2byte" {(".2byte".into(),format!(".2byte 0x{half:04x}"))}
                    else {(name.into(),format!("{name} {}, {}, {}",riscv_reg(rd.into()),riscv_reg(rd.into()),riscv_reg(rs2.into())))}
                }
            }
        }
        (1,6)|(1,7) => {
            let encoded = (((half as u32 >> 12) & 1) << 8) | (((half as u32 >> 10) & 3) << 3) | (((half as u32 >> 5) & 3) << 6) | (((half as u32 >> 3) & 3) << 1) | (((half as u32 >> 2) & 1) << 5);
            let dest=address.wrapping_add(sign_extend(encoded as u64,9) as u64);
            let rs1p=8+((half>>7)&7);let name=if funct3==6 {"beqz"}else{"bnez"};
            target=Some(dest);flow=Flow::Jump{target,conditional:true};
            (name.into(),format!("{name} {}, 0x{dest:x}",riscv_reg(rs1p.into())))
        }
        (2,0) => {
            let rd=(half>>7)&0x1f;let shift=(((half>>12)&1)<<5)|((half>>2)&0x1f);
            if rd==0||(bits==32&&shift&0x20!=0) {(".2byte".into(),format!(".2byte 0x{half:04x}"))}
            else {("slli".into(),format!("slli {}, {}",riscv_reg(rd.into()),riscv_unsigned_hex(shift.into())))}
        }
        (2,2)|(2,3) => {
            let rd=(half>>7)&0x1f;let wide=funct3==3;
            if rd==0||(wide&&bits!=64) {(".2byte".into(),format!(".2byte 0x{half:04x}"))}
            else {
                let immediate=if wide {(((half as u32>>2)&7)<<6)|(((half as u32>>5)&3)<<3)|(((half as u32>>12)&1)<<5)}
                    else {(((half as u32>>2)&3)<<6)|(((half as u32>>12)&1)<<5)|(((half as u32>>4)&7)<<2)};
                let name=if wide{"ld"}else{"lw"};
                (name.into(),format!("{name} {}, {}(sp)",riscv_reg(rd.into()),riscv_unsigned_hex(immediate)))
            }
        }
        (2,6)|(2,7) => {
            let rs2=(half>>2)&0x1f;let wide=funct3==7;
            if wide&&bits!=64 {(".2byte".into(),format!(".2byte 0x{half:04x}"))}
            else {
                let immediate=if wide {(((half as u32>>7)&7)<<6)|(((half as u32>>10)&7)<<3)}
                    else {(((half as u32>>7)&3)<<6)|(((half as u32>>9)&0xf)<<2)};
                let name=if wide{"sd"}else{"sw"};
                (name.into(),format!("{name} {}, {}(sp)",riscv_reg(rs2.into()),riscv_unsigned_hex(immediate)))
            }
        }
        (2,4) => {
            let rs1=(half>>7)&0x1f;let rs2=(half>>2)&0x1f;let link=half&(1<<12)!=0;
            if rs2==0&&rs1!=0&&!link {
                if rs1==1 {flow=Flow::Return;("ret".into(),"ret".into())}
                else {flow=Flow::Jump{target:None,conditional:false};("jr".into(),format!("jr {}",riscv_reg(rs1.into())))}
            } else if rs2==0&&rs1!=0&&link {
                flow=Flow::Call(None);("jalr".into(),format!("jalr {}({})",riscv_hex(0),riscv_reg(rs1.into())))
            } else if rs1==0&&rs2==0&&link {
                flow=Flow::Terminal;("ebreak".into(),"ebreak".into())
            } else if rs1!=0&&rs2!=0&&link { ("add".into(),format!("add {}, {}, {}",riscv_reg(rs1.into()),riscv_reg(rs1.into()),riscv_reg(rs2.into()))) }
            else if rs1!=0&&rs2!=0 { ("mv".into(),format!("mv {}, {}",riscv_reg(rs1.into()),riscv_reg(rs2.into()))) }
            else if rs1!=0 { ("add".into(),format!("add {}, {}, {}",riscv_reg(rs1.into()),riscv_reg(rs1.into()),riscv_reg(rs2.into()))) }
            else { (".2byte".into(),format!(".2byte 0x{half:04x}")) }
        }
        _ => (".2byte".into(),format!(".2byte 0x{half:04x}")),
    };
    Ok(Instruction { length: 2, mnemonic, text, target, flow })
}

fn riscv_reg(register:u32)->&'static str{match register{0=>"zero",1=>"ra",2=>"sp",3=>"gp",4=>"tp",5=>"t0",6=>"t1",7=>"t2",8=>"s0",9=>"s1",10=>"a0",11=>"a1",12=>"a2",13=>"a3",14=>"a4",15=>"a5",16=>"a6",17=>"a7",18=>"s2",19=>"s3",20=>"s4",21=>"s5",22=>"s6",23=>"s7",24=>"s8",25=>"s9",26=>"s10",27=>"s11",28=>"t3",29=>"t4",30=>"t5",31=>"t6",_=>"x?"}}
fn riscv_hex(value:i64)->String{if value<0{format!("-0x{:x}",value.unsigned_abs())}else if value<10{value.to_string()}else{format!("0x{value:x}")}}
fn riscv_unsigned_hex(value:u32)->String{if value<10{value.to_string()}else{format!("0x{value:x}")}}

fn read_u16(bytes: &[u8], little: bool) -> u16 { let b:[u8;2]=bytes[..2].try_into().unwrap(); if little {u16::from_le_bytes(b)} else {u16::from_be_bytes(b)} }
fn read_u32(bytes: &[u8], little: bool) -> u32 { let b:[u8;4]=bytes[..4].try_into().unwrap(); if little {u32::from_le_bytes(b)} else {u32::from_be_bytes(b)} }
fn sign_extend(value: u64, width: u32) -> i64 { ((value << (64-width)) as i64) >> (64-width) }
