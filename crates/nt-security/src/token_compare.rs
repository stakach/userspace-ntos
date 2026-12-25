//! `NtCompareTokens`: whether two tokens give the same result in every access check.

use crate::{AccessToken, TokenPrivilege};

impl AccessToken {
    /// The same user, groups, restricting SIDs, privileges and package, with the same attributes, in any
    /// order. Identity, type and default objects do not count.
    pub fn grants_same_access(&self, other: &Self) -> bool {
        self.user == other.user
            && self.user_attributes == other.user_attributes
            && same_entries(&self.groups, &other.groups, PartialEq::eq)
            && same_entries(&self.restricted_sids, &other.restricted_sids, PartialEq::eq)
            && same_entries(&self.privileges, &other.privileges, same_privilege)
            && match (&self.low_box, &other.low_box) {
                (Some(first), Some(second)) => first.grants_same_access(second),
                (None, None) => true,
                _ => false,
            }
    }
}

fn same_entries<T>(first: &[T], second: &[T], same: impl Fn(&T, &T) -> bool) -> bool {
    first.len() == second.len() && first.iter().all(|a| second.iter().any(|b| same(a, b)))
}

fn same_privilege(first: &TokenPrivilege, second: &TokenPrivilege) -> bool {
    first.luid == second.luid
        && AccessToken::privilege_attributes(first) == AccessToken::privilege_attributes(second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_and_identity_do_not_matter() {
        let token = AccessToken::admin(7);
        let mut other = token.clone();
        other.groups.reverse();
        other.privileges.reverse();
        other.session_id += 1;
        assert!(token.grants_same_access(&other));
    }

    #[test]
    fn any_difference_an_access_check_can_see_counts() {
        let token = AccessToken::admin(7);
        assert!(!token.grants_same_access(&AccessToken::user(7)));

        let mut other = token.clone();
        other.user_attributes ^= 0x10;
        assert!(!token.grants_same_access(&other));

        let mut other = token.clone();
        other.groups[0].make_deny_only();
        assert!(!token.grants_same_access(&other));

        let mut other = token.clone();
        other.restricted_sids.push(token.groups[0].clone());
        assert!(!token.grants_same_access(&other));

        let mut other = token.clone();
        other.privileges[0].enabled = !other.privileges[0].enabled;
        assert!(!token.grants_same_access(&other));

        let mut other = token.clone();
        other.privileges.pop();
        assert!(!token.grants_same_access(&other));
    }
}
