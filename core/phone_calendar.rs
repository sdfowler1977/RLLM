//! Prepare an Android calendar editor when the user supplied a complete simple
//! appointment. Other scheduling instructions remain with the UI task.
use super::*;

fn visible_words(node: &Json) -> String {
    let label=text(node,"text");
    let description=text(node,"description");
    let value=if label.is_empty() || label==description {description} else if description.is_empty(){label} else{format!("{label} {description}")};
    value.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

fn display_time(local: &str) -> Option<(String,String,String)> {
    let (date,time)=local.split_once('T')?;
    let (hour,minute)=time.split_once(':')?;
    let h=hour.parse::<u32>().ok()?;
    let mut ymd=date.split('-');
    let year=ymd.next()?;
    let month=ymd.next()?.parse::<usize>().ok()?;
    let day=ymd.next()?.parse::<u32>().ok()?;
    let short=["jan","feb","mar","apr","may","jun","jul","aug","sep","oct","nov","dec"].get(month.checked_sub(1)?)?;
    Some((format!("{short} {day}, {year}"),format!("{}:{minute} {}",(h+11)%12+1,if h<12{"am"}else{"pm"}),time.to_owned()))
}

pub(super) fn save_location(tree: &[Json], event: &Json) -> Option<(u32,u32)> {
    let title=text(event,"title").to_lowercase();
    let (date,time,clock)=display_time(&text(event,"local_start"))?;
    let visible: Vec<_>=tree.iter().map(visible_words).collect();
    if !tree.iter().any(|n|text(n,"text").to_lowercase()==title)
        || !visible.iter().any(|s|s.contains(&date))
        || !tree.iter().any(|n|{
            let value=text(n,"text").split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
            let description=text(n,"description").to_lowercase();
            (value==time || value==clock) && (description.is_empty() || description.starts_with("start time"))
        }) {return None;}
    let mut controls=tree.iter().filter(|n|visible_words(n)=="save" && text(n,"class").ends_with("Button"));
    let bounds=text(controls.next()?,"bounds");
    if controls.next().is_some() || bounds.contains('-'){return None;}
    let points: Vec<u32>=bounds.split(|c:char|!c.is_ascii_digit()).filter(|s|!s.is_empty())
        .map(str::parse).collect::<std::result::Result<_,_>>().ok()?;
    let [left,top,right,bottom]=points.as_slice() else{return None;};
    if left>=right || top>=bottom || *right>32767 || *bottom>32767{return None;}
    Some(((left+right)/2,(top+bottom)/2))
}

pub(super) fn saved_on_screen(tree: &[Json], event: &Json) -> bool {
    let local=text(event,"local_start");
    let Some((short_date,time,clock))=display_time(&local) else{return false;};
    let title=text(event,"title").to_lowercase();
    let words:Vec<_>=tree.iter().map(visible_words).collect();
    if words.iter().any(|s|s=="save" || s.starts_with("new event:")) {return false;}
    if words.iter().any(|s|s=="event saved"){return true;}
    let Some((date,_))=local.split_once('T') else {return false;};
    let Some((year,md))=date.split_once('-') else{return false;};
    let Some((month,day))=md.split_once('-') else{return false;};
    let Some(month)=month.parse::<usize>().ok().and_then(|m|m.checked_sub(1)).and_then(|m|MONTHS.get(m)) else{return false;};
    let long_date=format!("{} {month} {year}",day.trim_start_matches('0'));
    words.iter().any(|s|s.contains(&short_date)||s.contains(&long_date)) && tree.iter().any(|n|{
        let description=text(n,"description").split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
        description.starts_with(&format!("{title},")) && (description.contains(&time)||description.contains(&clock))
    })
}

const MONTHS:[&str;12]=["january","february","march","april","may","june","july","august","september","october","november","december"];

fn explicit_date(year:u32,month:usize,day:u32) -> Option<String> {
    let leap=year%4==0 && (year%100!=0 || year%400==0);
    let limit=*[31,if leap{29}else{28},31,30,31,30,31,31,30,31,30,31].get(month.checked_sub(1)?)?;
    (year>=1900 && year<=9999 && (1..=limit).contains(&day)).then(||format!("{year:04}-{month:02}-{day:02}"))
}

fn date_clause(words:&[String],relative:impl Fn(i64)->String)->Option<(usize,usize,String)> {
    for (i,w) in words.iter().enumerate() {
        let w=w.trim_end_matches([',','.']).to_ascii_lowercase();
        let start=if i>0 && matches!(words[i-1].to_ascii_lowercase().as_str(),"for"|"on"){i-1}else{i};
        if matches!(w.as_str(),"today"|"tomorrow"){return Some((start,i+1,relative(i64::from(w=="tomorrow"))));}
        if let Some(month)=MONTHS.iter().position(|m|w==*m || w==m[..3]) {
            let d=words.get(i+1)?.trim_end_matches(',').to_ascii_lowercase();
            let end=d.find(|c:char|!c.is_ascii_digit()).unwrap_or(d.len());
            if !matches!(&d[end..],""|"st"|"nd"|"rd"|"th"){return None;}
            let year=words.get(i+2)?.trim_end_matches([',','.']).parse().ok()?;
            return Some((start,i+3,explicit_date(year,month+1,d[..end].parse().ok()?)?));
        }
        if w.len()==10 {
            let pieces:Vec<_>=w.split('-').collect();
            if let [y,m,d]=pieces.as_slice(){return Some((start,i+1,explicit_date(y.parse().ok()?,m.parse().ok()?,d.parse().ok()?)?));}
        }
    }
    None
}

pub(super) fn draft(prompt: &str, app: &str, day: impl Fn(i64) -> String) -> Json {
    let mut words:Vec<String>=prompt.split_whitespace().map(str::to_owned).collect();
    let Some((i,end,date))=date_clause(&words,day) else{return Null;};
    words.drain(i..end);
    let mut original=words.join(" ");
    for prep in [" on "," in "," to "," using "] {
        for article in ["","my ","the "] {
            let clause=format!("{prep}{article}{app}");
            if let Some(i)=original.to_ascii_lowercase().find(&clause){
                let end=i+clause.len();
                if original[end..].chars().next().is_none_or(|c|c.is_whitespace()||c.is_ascii_punctuation()){original.replace_range(i..end,"");}
            }
        }
    }
    let lower = original.to_ascii_lowercase();
    let header = ["add ", "create ", "schedule ", "please add ", "please create ", "please schedule "]
        .into_iter().find(|prefix| lower.starts_with(prefix));
    let Some(header) = header else { return Null };
    let Some(at) = lower.find(" at ") else { return Null };
    if at <= header.len() { return Null; }
    let mut start = header.len();
    for prefix in ["the entry ", "an entry for ", "an event called ", "an event named ", "the event ", "an ", "a "] {
        if lower[start..at].starts_with(prefix) { start += prefix.len(); break; }
    }
    let title = original[start..at].trim_matches('"').trim();
    if title.is_empty() || title.len()>256 { return Null; }
    let tail = lower[at+4..].replace("p.m.","pm").replace("a.m.","am");
    let tail = tail.trim_end_matches(['.','!',',']);
    let clock = tail.trim().replace(' ',"");
    let (clock, period) = if let Some(t)=clock.strip_suffix("pm") { (t,Some(true)) }
        else if let Some(t)=clock.strip_suffix("am") { (t,Some(false)) } else { (clock.as_str(),None) };
    let (hh,mm) = clock.split_once(':').unwrap_or((clock,"00"));
    if hh.len()>2 || mm.len()!=2 || !hh.bytes().chain(mm.bytes()).all(|b|b.is_ascii_digit()) {return Null;}
    let (Ok(mut hour),Ok(minute))=(hh.parse::<u8>(),mm.parse::<u8>()) else {return Null};
    if minute>=60 || hour>=24 {return Null;}
    if let Some(pm)=period {
        if !(1..=12).contains(&hour) {return Null;}
        hour=hour%12+if pm {12}else{0};
    } else if !clock.contains(':') { return Null; }
    obj(vec![("action",s("calendar_draft")),("title",s(title)),
        ("local_start",s(&format!("{date}T{hour:02}:{minute:02}")))])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resolves_user_fields_and_leaves_complex_requests_to_the_model() {
        let day=|n| if n==1 { "2026-12-12".to_owned() } else { "2026-12-11".to_owned() };
        let event=draft("Add the entry appointment at 1:00 p.m. on Google Calendar for tomorrow","google calendar",day);
        assert_eq!(text(&event,"title"),"appointment");
        assert_eq!(text(&event,"local_start"),"2026-12-12T13:00");
        for prompt in ["Add the entry appointment on Google Calendar for December 12th, 2026 at 1 p.m.",
                       "Add the entry appointment at 1:00 p.m. on Google Calendar for December 12, 2026"] {
            assert_eq!(event,draft(prompt,"google calendar",day));
        }
        assert_eq!(draft("Add lunch at 1pm on Google Calendar tomorrow with Alice","google calendar",day),Null);
    }
}
