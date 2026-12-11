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
        || !visible.iter().any(|s|s==&time || s==&clock) {return None;}
    let mut controls=tree.iter().filter(|n|visible_words(n)=="save" && text(n,"class").ends_with("Button"));
    let bounds=text(controls.next()?,"bounds");
    if controls.next().is_some(){return None;}
    let points: Vec<u32>=bounds.split(|c:char|!c.is_ascii_digit()).filter(|s|!s.is_empty())
        .map(str::parse).collect::<std::result::Result<_,_>>().ok()?;
    let [left,top,right,bottom]=points.as_slice() else{return None;};
    if left>=right || top>=bottom || *right>32767 || *bottom>32767{return None;}
    Some(((left+right)/2,(top+bottom)/2))
}

pub(super) fn saved_on_screen(tree: &[Json], event: &Json) -> bool {
    let Some((_,time,clock))=display_time(&text(event,"local_start")) else{return false;};
    let title=text(event,"title").to_lowercase();
    let words:Vec<_>=tree.iter().map(visible_words).collect();
    !words.iter().any(|s|s=="save" || s.starts_with("new event:")) &&
        words.iter().any(|s|s=="event saved" || (s.starts_with(&format!("{title},")) && (s.contains(&time) || s.contains(&clock))))
}

pub(super) fn draft(prompt: &str, app: &str, day: impl Fn(i64) -> String) -> Json {
    let original = prompt.split_whitespace().collect::<Vec<_>>().join(" ");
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
    let mut tail = lower[at+4..].trim_end_matches(['.','!']).replace("p.m.","pm").replace("a.m.","am");
    let when = match ["tomorrow","today"].into_iter().find(|w| tail.split_whitespace().any(|v|v==*w)) {
        Some("tomorrow") => 1, Some(_) => 0, None => return Null
    };
    let date_word = if when==1 { "tomorrow" } else { "today" };
    for clause in [format!(" on {app}"),format!(" in {app}"),format!(" to {app}"),format!(" on my {app}"),format!(" in my {app}"),
                   format!(" for {date_word}"),format!(" {date_word}")] {
        tail=tail.replace(&clause,"");
    }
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
        ("local_start",s(&format!("{}T{hour:02}:{minute:02}",day(when))))])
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
        assert_eq!(draft("Add lunch at 1pm on Google Calendar tomorrow with Alice","google calendar",day),Null);
    }
}
