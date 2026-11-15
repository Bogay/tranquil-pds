use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonEmptySet<T: Ord>(BTreeSet<T>);

impl<T: Ord> NonEmptySet<T> {
    pub fn new(items: impl IntoIterator<Item = T>) -> Option<Self> {
        let set: BTreeSet<T> = items.into_iter().collect();
        (!set.is_empty()).then_some(Self(set))
    }

    pub fn of(item: T) -> Self {
        Self(BTreeSet::from([item]))
    }

    pub fn with(mut self, item: T) -> Self {
        self.0.insert(item);
        self
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.0.iter()
    }

    pub fn contains(&self, item: &T) -> bool {
        self.0.contains(item)
    }

    pub fn is_subset(&self, other: &Self) -> bool {
        self.0.is_subset(&other.0)
    }

    pub fn single(&self) -> Option<&T> {
        match self.0.len() {
            1 => self.0.first(),
            _ => None,
        }
    }
}

impl<T: Ord + Clone> NonEmptySet<T> {
    pub fn intersection(&self, other: &Self) -> Option<Self> {
        Self::new(self.0.intersection(&other.0).cloned())
    }

    pub fn difference(&self, other: &Self) -> Option<Self> {
        Self::new(self.0.difference(&other.0).cloned())
    }
}
