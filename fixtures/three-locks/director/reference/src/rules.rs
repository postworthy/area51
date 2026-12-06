use crate::contract::{Code, Score};
pub fn score(secret: Code, guess: Code) -> Score {
    let mut exact = 0;
    let mut used = [false; 3];
    for i in 0..3 {
        if secret[i] == guess[i] {
            exact += 1;
            used[i] = true;
        }
    }
    let mut misplaced = 0;
    for j in 0..3 {
        if secret[j] != guess[j] {
            if let Some(i) = (0..3).find(|&i| !used[i] && secret[i] == guess[j]) {
                used[i] = true;
                misplaced += 1;
            }
        }
    }
    Score { exact, misplaced }
}
