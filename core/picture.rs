//! The bundled wallpapers. The files are the ones the Android build packages;
//! the Windows imaging component decodes them and the Linux window decodes
//! them with the product's own JPEG and PNG readers. A picture that cannot be
//! decoded is reported, and the window keeps its plain surface.
use super::raster::Picture;

#[cfg(windows)]
pub fn start() {
    wic::start();
}
#[cfg(not(windows))]
pub fn start() {}

#[cfg(windows)]
pub fn from_file(path: &str) -> std::result::Result<Picture, String> {
    wic::from_file(path)
}
#[cfg(not(windows))]
pub fn from_file(path: &str) -> std::result::Result<Picture, String> {
    system::from_file(path)
}

#[cfg(windows)]
pub fn bundled(dark: bool) -> std::result::Result<Picture, String> {
    wic::bundled(dark)
}
#[cfg(not(windows))]
pub fn bundled(dark: bool) -> std::result::Result<Picture, String> {
    system::bundled(dark)
}

fn fit(mut picture: Picture) -> Picture {
    while picture.width > 2560 || picture.height > 2560 {
        picture = picture.half();
    }
    picture
}

#[cfg(not(windows))]
mod system {
    use super::fit;
    use super::super::jpeg;
    use super::super::raster::Picture;

    static DARK: &[u8] = include_bytes!("../platform/linux/wallpaper_dark.jpg");
    static LIGHT: &[u8] = include_bytes!("../platform/windows/wallpaper_light.jpg");

    /// A picture the user chose, read from its file.
    pub fn from_file(path: &str) -> Result<Picture, String> {
        let bytes = std::fs::read(path).map_err(|error| format!("{}: {error}", path))?;
        let picture = if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
            png(&bytes)?
        } else {
            jpeg::decode(&bytes)?
        };
        Ok(fit(picture))
    }

    /// The bundled wallpaper for the theme.
    pub fn bundled(dark: bool) -> Result<Picture, String> {
        Ok(fit(jpeg::decode(if dark { DARK } else { LIGHT })?))
    }

    fn be32(bytes: &[u8], at: usize) -> u32 {
        u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    }

    /// An 8 or 16 bit, non-interlaced PNG read with the crate's own inflate:
    /// the row filters are undone here and the samples become opaque pixels.
    fn png(bytes: &[u8]) -> Result<Picture, String> {
        let mut at = 8usize;
        let (mut width, mut height, mut depth, mut color, mut interlace) = (0u32, 0u32, 0u8, 0u8, 0u8);
        let mut palette: Vec<u32> = Vec::new();
        let mut idat: Vec<u8> = Vec::new();
        while at + 8 <= bytes.len() {
            let length = be32(bytes, at) as usize;
            let kind = [bytes[at + 4], bytes[at + 5], bytes[at + 6], bytes[at + 7]];
            let Some(data) = bytes.get(at + 8..at + 8 + length) else {
                return Err("The PNG image is truncated".into());
            };
            match &kind {
                b"IHDR" => {
                    width = be32(data, 0);
                    height = be32(data, 4);
                    depth = data[8];
                    color = data[9];
                    interlace = data[12];
                }
                b"PLTE" => {
                    for triple in data.chunks(3) {
                        palette.push(0xFF00_0000 | ((triple[0] as u32) << 16) | ((triple[1] as u32) << 8) | triple[2] as u32);
                    }
                }
                b"IDAT" => idat.extend_from_slice(data),
                _ => {}
            }
            at += 12 + length;
            if kind == *b"IEND" {
                break;
            }
        }
        if width == 0 || height == 0 || width > 16384 || height > 16384 {
            return Err("The PNG image has no usable size".into());
        }
        if depth != 8 && depth != 16 {
            return Err("The PNG image is not 8 or 16 bit".into());
        }
        if interlace != 0 {
            return Err("The PNG image is interlaced".into());
        }
        let channels = match color {
            0 => 1,
            2 => 3,
            3 => 1,
            4 => 2,
            6 => 4,
            other => return Err(format!("The PNG image color type {other} is not supported")),
        };
        if color == 3 && depth != 8 {
            return Err("The PNG image palette is not 8 bit".into());
        }
        let stride = width as usize * channels * (depth as usize / 8);
        let expected = (stride + 1) * height as usize;
        if idat.len() < 2 || idat[0] != 0x78 {
            return Err("The PNG image stream is not zlib".into());
        }
        let raw = crate::compression::inflate(&idat[2..], expected)?;
        let mut pixels = vec![0u32; (width as usize) * (height as usize)];
        let mut previous = vec![0u8; stride];
        let mut line = vec![0u8; stride];
        let step = channels * (depth as usize / 8);
        for row in 0..height as usize {
            let filter = raw[row * (stride + 1)];
            let source = &raw[row * (stride + 1) + 1..row * (stride + 1) + 1 + stride];
            for index in 0..stride {
                let left = if index >= step { line[index - step] as i32 } else { 0 };
                let up = previous[index] as i32;
                let corner = if index >= step { previous[index - step] as i32 } else { 0 };
                let sample = source[index] as i32;
                line[index] = match filter {
                    0 => sample as u8,
                    1 => (sample + left) as u8,
                    2 => (sample + up) as u8,
                    3 => (sample + (left + up) / 2) as u8,
                    4 => {
                        let estimate = left + up - corner;
                        let (pa, pb, pc) = ((estimate - left).abs(), (estimate - up).abs(), (estimate - corner).abs());
                        let predictor = if pa <= pb && pa <= pc { left } else if pb <= pc { up } else { corner };
                        (sample + predictor) as u8
                    }
                    other => return Err(format!("The PNG image row filter {other} is unknown")),
                };
            }
            for index in 0..width as usize {
                let base = index * channels;
                let read = |channel: usize| line[base + channel * (depth as usize / 8)] as u32;
                let (red, green, blue, alpha) = match color {
                    0 => {
                        let value = read(0);
                        (value, value, value, 255)
                    }
                    2 => (read(0), read(1), read(2), 255),
                    3 => {
                        let entry = *palette.get(read(0) as usize).ok_or("The PNG image palette is short")?;
                        ((entry >> 16) & 255, (entry >> 8) & 255, entry & 255, 255)
                    }
                    4 => (read(0), read(0), read(0), read(1)),
                    _ => (read(0), read(1), read(2), read(3)),
                };
                pixels[row * width as usize + index] =
                    ((alpha & 255) << 24) | ((red & 255) << 16) | ((green & 255) << 8) | (blue & 255);
            }
            previous.copy_from_slice(&line);
        }
        Ok(Picture { width: width as usize, height: height as usize, pixels })
    }
}

#[cfg(windows)]
mod wic {
    use super::fit;
    use super::raster::Picture;
    use std::ffi::c_void;

    static DARK: &[u8] = include_bytes!("../res/drawable-nodpi/wallpaper_dark.webp");
    static LIGHT: &[u8] = include_bytes!("../platform/windows/wallpaper_light.jpg");

    #[repr(C)]
    struct Guid {
        a: u32,
        b: u16,
        c: u16,
        d: [u8; 8],
    }

    const FACTORY_CLASS: Guid = Guid { a: 0xcacaf262, b: 0x9370, c: 0x4615, d: [0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a] };
    const FACTORY: Guid = Guid { a: 0xec5ec8a9, b: 0xc395, c: 0x4314, d: [0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70] };
    const BGRA: Guid = Guid { a: 0x6fddc324, b: 0x4e03, c: 0x4bfe, d: [0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f] };

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(reserved: *mut c_void, model: u32) -> i32;
        fn CoCreateInstance(class: *const Guid, outer: *mut c_void, context: u32, interface: *const Guid, out: *mut *mut c_void) -> i32;
    }

    unsafe fn slot(object: *mut c_void, index: usize) -> usize {
        let table = *(object as *const *const usize);
        *table.add(index)
    }

    struct Held(*mut c_void);

    impl Drop for Held {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let release: unsafe extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(slot(self.0, 2));
                    release(self.0);
                }
            }
        }
    }

    fn failed(step: &str, code: i32) -> String {
        format!("{step} failed ({:#010x})", code as u32)
    }

    pub fn start() {
        unsafe { CoInitializeEx(std::ptr::null_mut(), 2); }
    }

    fn factory() -> Result<Held, String> {
        let mut out = std::ptr::null_mut();
        let code = unsafe { CoCreateInstance(&FACTORY_CLASS, std::ptr::null_mut(), 1, &FACTORY, &mut out) };
        if code < 0 || out.is_null() {
            return Err(failed("The imaging component", code));
        }
        Ok(Held(out))
    }

    fn pixels(factory: &Held, decoder: &Held) -> Result<Picture, String> {
        unsafe {
            let mut frame = std::ptr::null_mut();
            let get_frame: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32 = std::mem::transmute(slot(decoder.0, 13));
            let code = get_frame(decoder.0, 0, &mut frame);
            if code < 0 || frame.is_null() {
                return Err(failed("Picture frame", code));
            }
            let frame = Held(frame);
            let mut converter = std::ptr::null_mut();
            let create: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 = std::mem::transmute(slot(factory.0, 10));
            let code = create(factory.0, &mut converter);
            if code < 0 || converter.is_null() {
                return Err(failed("Picture converter", code));
            }
            let converter = Held(converter);
            let initialize: unsafe extern "system" fn(*mut c_void, *mut c_void, *const Guid, u32, *mut c_void, f64, u32) -> i32 = std::mem::transmute(slot(converter.0, 8));
            let code = initialize(converter.0, frame.0, &BGRA, 0, std::ptr::null_mut(), 0.0, 0);
            if code < 0 {
                return Err(failed("Picture conversion", code));
            }
            let (mut width, mut height) = (0u32, 0u32);
            let size: unsafe extern "system" fn(*mut c_void, *mut u32, *mut u32) -> i32 = std::mem::transmute(slot(converter.0, 3));
            let code = size(converter.0, &mut width, &mut height);
            if code < 0 || width == 0 || height == 0 || width > 16384 || height > 16384 {
                return Err(failed("Picture size", code));
            }
            let mut pixels = vec![0u32; width as usize * height as usize];
            let copy: unsafe extern "system" fn(*mut c_void, *const c_void, u32, u32, *mut u8) -> i32 = std::mem::transmute(slot(converter.0, 7));
            let code = copy(converter.0, std::ptr::null(), width * 4, width * height * 4, pixels.as_mut_ptr() as *mut u8);
            if code < 0 {
                return Err(failed("Picture pixels", code));
            }
            Ok(Picture { width: width as usize, height: height as usize, pixels })
        }
    }

    fn decode(bytes: &[u8]) -> Result<Picture, String> {
        let factory = factory()?;
        unsafe {
            let mut stream = std::ptr::null_mut();
            let create: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 = std::mem::transmute(slot(factory.0, 14));
            let code = create(factory.0, &mut stream);
            if code < 0 || stream.is_null() {
                return Err(failed("Picture stream", code));
            }
            let stream = Held(stream);
            let fill: unsafe extern "system" fn(*mut c_void, *const u8, u32) -> i32 = std::mem::transmute(slot(stream.0, 16));
            let code = fill(stream.0, bytes.as_ptr(), bytes.len() as u32);
            if code < 0 {
                return Err(failed("Picture bytes", code));
            }
            let mut decoder = std::ptr::null_mut();
            let open: unsafe extern "system" fn(*mut c_void, *mut c_void, *const Guid, u32, *mut *mut c_void) -> i32 = std::mem::transmute(slot(factory.0, 4));
            let code = open(factory.0, stream.0, std::ptr::null(), 0, &mut decoder);
            if code < 0 || decoder.is_null() {
                return Err(failed("Picture decoder", code));
            }
            pixels(&factory, &Held(decoder))
        }
    }

    /// A picture the user chose, read from its file.
    pub fn from_file(path: &str) -> Result<Picture, String> {
        use std::os::windows::ffi::OsStrExt;
        let factory = factory()?;
        let name: Vec<u16> = std::ffi::OsStr::new(path).encode_wide().chain(std::iter::once(0)).collect();
        unsafe {
            let mut decoder = std::ptr::null_mut();
            let open: unsafe extern "system" fn(*mut c_void, *const u16, *const Guid, u32, u32, *mut *mut c_void) -> i32 = std::mem::transmute(slot(factory.0, 3));
            let code = open(factory.0, name.as_ptr(), std::ptr::null(), 0x8000_0000, 0, &mut decoder);
            if code < 0 || decoder.is_null() {
                return Err(failed("Picture file", code));
            }
            pixels(&factory, &Held(decoder)).map(fit)
        }
    }

    /// The bundled wallpaper for the theme.
    pub fn bundled(dark: bool) -> Result<Picture, String> {
        decode(if dark { DARK } else { LIGHT }).map(fit)
    }
}