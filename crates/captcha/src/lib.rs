//! Bounded server-side rotation challenge generation and verification.
use mestor_protocol::{
    account::FlowId,
    captcha::{ChallengeImages, IMAGE_BYTES, IMAGE_SIDE, TURN_STEPS, Turn},
};

const MARKS: usize = 5;
const MARK_CENTERS: [(i8, i8); MARKS] = [(-17, -17), (15, -13), (-9, 17), (18, 15), (1, -2)];
const RADII: [f32; MARKS] = [7.0, 5.0, 7.0, 4.0, 6.0];
const COLORS: [u8; MARKS] = [249, 147, 211, 120, 178];

pub struct Puzzle {
    id: FlowId,
    solution: Turn,
    offsets: [u8; MARKS * 2],
}

#[derive(Clone, Copy, Debug)]
pub struct EntropyError;

impl Puzzle {
    pub fn generate() -> Result<Self, EntropyError> {
        for _ in 0..16 {
            let mut bytes = [0; 17 + MARKS * 2];
            getrandom::fill(&mut bytes).map_err(|_| EntropyError)?;
            // 207 is a multiple of 69. Skip the three starting turns that
            // would already be accepted without moving the image.
            if bytes[16] >= 207 {
                continue;
            }
            let id = FlowId::new(bytes[..16].try_into().map_err(|_| EntropyError)?)
                .map_err(|_| EntropyError)?;
            let solution = Turn::new(2 + bytes[16] % 69).map_err(|_| EntropyError)?;
            return Ok(Self {
                id,
                solution,
                offsets: bytes[17..].try_into().map_err(|_| EntropyError)?,
            });
        }
        Err(EntropyError)
    }

    pub fn id(&self) -> FlowId {
        self.id
    }

    pub fn solution(&self) -> Turn {
        self.solution
    }

    pub fn render(self) -> ChallengeImages {
        let reference = self.raster(0);
        let scrambled = self.raster(TURN_STEPS - self.solution.steps());
        ChallengeImages {
            id: self.id,
            reference,
            scrambled,
        }
    }

    fn raster(&self, turn: u8) -> Box<[u8; IMAGE_BYTES]> {
        let angle = f32::from(turn) * (std::f32::consts::TAU / f32::from(TURN_STEPS));
        let (sin, cos) = angle.sin_cos();
        let center = (IMAGE_SIDE as f32 - 1.0) / 2.0;
        let mut pixels = Box::new([22; IMAGE_BYTES]);
        let centers: [(f32, f32); MARKS] = std::array::from_fn(|i| {
            let (x, y) = MARK_CENTERS[i];
            let jitter_x = (self.offsets[i * 2] % 7) as i8 - 3;
            let jitter_y = (self.offsets[i * 2 + 1] % 7) as i8 - 3;
            (f32::from(x + jitter_x), f32::from(y + jitter_y))
        });
        for (index, pixel) in pixels.iter_mut().enumerate() {
            let dx = (index % IMAGE_SIDE) as f32 - center;
            let dy = (index / IMAGE_SIDE) as f32 - center;
            let radius_squared = dx * dx + dy * dy;
            if radius_squared > 38.0 * 38.0 {
                continue;
            }
            *pixel = if radius_squared > 36.0 * 36.0 {
                102
            } else {
                43
            };
            let x = cos * dx + sin * dy;
            let y = cos * dy - sin * dx;
            for (i, (mark_x, mark_y)) in centers.iter().copied().enumerate() {
                let (mx, my) = ((x - mark_x).abs(), (y - mark_y).abs());
                let radius = RADII[i];
                let inside = if i % 2 == 0 {
                    mx * mx + my * my <= radius * radius
                } else {
                    mx.max(my) <= radius
                };
                if inside {
                    *pixel = COLORS[i];
                }
            }
        }
        pixels
    }
}

pub fn accepts(expected: Turn, submitted: Turn) -> bool {
    let difference = expected.steps().abs_diff(submitted.steps());
    difference.min(TURN_STEPS - difference) <= 1
}
