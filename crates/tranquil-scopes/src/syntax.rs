use std::fmt;

use crate::error::ParseFailure;

pub(crate) struct ScopeSyntax<'a> {
    pub prefix: &'a str,
    positional: Option<String>,
    params: Vec<(String, String)>,
}

fn decode(raw: &str) -> Result<String, ParseFailure> {
    urlencoding::decode(raw)
        .map(|s| s.into_owned())
        .map_err(|_| ParseFailure::InvalidEncoding)
}

impl<'a> ScopeSyntax<'a> {
    pub fn parse(text: &'a str) -> Result<Self, ParseFailure> {
        let (base, query) = match text.split_once('?') {
            Some((base, query)) => (base, Some(query)),
            None => (text, None),
        };
        let (prefix, positional) = match base.split_once(':') {
            Some((prefix, positional)) => (prefix, Some(decode(positional)?)),
            None => (base, None),
        };
        let params = query
            .into_iter()
            .flat_map(|q| q.split('&'))
            .filter(|part| !part.is_empty())
            .map(|part| {
                let (name, value) = part.split_once('=').ok_or(ParseFailure::MalformedParam)?;
                Ok((decode(name)?, decode(value)?))
            })
            .collect::<Result<Vec<_>, ParseFailure>>()?;

        Ok(Self {
            prefix,
            positional,
            params,
        })
    }

    pub fn positional(&mut self) -> Option<String> {
        self.positional.take()
    }

    pub fn named_multi(&mut self, name: &str) -> Option<Vec<String>> {
        let (taken, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.params)
            .into_iter()
            .partition(|(key, _)| key == name);
        self.params = rest;
        (!taken.is_empty()).then(|| taken.into_iter().map(|(_, value)| value).collect())
    }

    pub fn named_single(&mut self, name: &'static str) -> Result<Option<String>, ParseFailure> {
        match self.named_multi(name) {
            None => Ok(None),
            Some(mut values) if values.len() == 1 => Ok(values.pop()),
            Some(_) => Err(ParseFailure::RepeatedParam(name)),
        }
    }

    pub fn multi(&mut self, name: &'static str) -> Result<Option<Vec<String>>, ParseFailure> {
        match (self.positional(), self.named_multi(name)) {
            (Some(_), Some(_)) => Err(ParseFailure::PositionalAndNamed(name)),
            (Some(value), None) => Ok(Some(vec![value])),
            (None, named) => Ok(named),
        }
    }

    pub fn single(&mut self, name: &'static str) -> Result<Option<String>, ParseFailure> {
        match (self.positional(), self.named_single(name)?) {
            (Some(_), Some(_)) => Err(ParseFailure::PositionalAndNamed(name)),
            (Some(value), None) => Ok(Some(value)),
            (None, named) => Ok(named),
        }
    }

    pub fn finish(self) -> Result<(), ParseFailure> {
        if self.positional.is_some() {
            return Err(ParseFailure::UnexpectedPositional);
        }
        match self.params.into_iter().next() {
            Some((name, _)) => Err(ParseFailure::UnknownParam(name)),
            None => Ok(()),
        }
    }
}

fn is_plain(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.' | b'_' | b'~' | b'*' | b':' | b'/' | b'+' | b',' | b'@'
        )
}

struct Encoded<'a>(&'a str);

impl fmt::Display for Encoded<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.bytes().try_for_each(|byte| match is_plain(byte) {
            true => write!(f, "{}", byte as char),
            false => write!(f, "%{byte:02X}"),
        })
    }
}

pub(crate) fn write_scope(
    f: &mut fmt::Formatter<'_>,
    prefix: &str,
    positional: Option<&str>,
    params: &[(&str, &str)],
) -> fmt::Result {
    f.write_str(prefix)?;
    if let Some(value) = positional {
        write!(f, ":{}", Encoded(value))?;
    }
    params
        .iter()
        .enumerate()
        .try_for_each(|(index, (name, value))| {
            let separator = match index {
                0 => '?',
                _ => '&',
            };
            write!(f, "{separator}{name}={}", Encoded(value))
        })
}
