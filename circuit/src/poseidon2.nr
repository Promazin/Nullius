// BN254 Poseidon2 sponge helpers matching Noir v1.0.0's std::hash::poseidon2
// and Go's oracle/internal/smt/poseidon2.go (t = 4, rate = 3, capacity = 1).

global RATE: u32 = 3;
global TWO_POW_64: Field = 18446744073709551616;

pub fn hash_n<let N: u32>(inputs: [Field; N]) -> Field {
    let mut state: [Field; 4] = [0, 0, 0, (N as Field) * TWO_POW_64];

    let full_blocks = N / RATE;
    for i in 0..full_blocks {
        for j in 0..RATE {
            state[j] += inputs[i * RATE + j];
        }
        state = std::hash::poseidon2_permutation(state);
    }

    let absorbed = full_blocks * RATE;
    let rem = N % RATE;
    for i in 0..rem {
        state[i] += inputs[absorbed + i];
    }

    std::hash::poseidon2_permutation(state)[0]
}

pub fn hash_2(a: Field, b: Field) -> Field {
    hash_n([a, b])
}

pub fn hash_3(a: Field, b: Field, c: Field) -> Field {
    hash_n([a, b, c])
}

pub fn hash_4(a: Field, b: Field, c: Field, d: Field) -> Field {
    hash_n([a, b, c, d])
}

pub fn hash_6(a: Field, b: Field, c: Field, d: Field, e: Field, f: Field) -> Field {
    hash_n([a, b, c, d, e, f])
}

#[test]
fn test_poseidon2_golden_vectors_match_go() {
    // Matches Go TestPoseidon2MatchesNoirReferenceVectors
    let h00 = hash_2(0, 0);
    assert(h00 == 0x0b63a53787021a4a962a452c2921b3663aff1ffd8d5510540f8e659e782956f1);

    let h12 = hash_2(1, 2);
    assert(h12 == 0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383);

    let h12345 = hash_n([1, 2, 3, 4, 5]);
    assert(h12345 == 0x2247be7014a54d17342a7ef677f58d28877780d203860396967f5d0a18d259db);
}
