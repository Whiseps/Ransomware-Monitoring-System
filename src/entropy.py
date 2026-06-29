import math
from pathlib import Path
from config import MIN_ENTROPY_FILE_SIZE


class EntropyAnalyzer:
    """
    Calculates Shannon entropy for files.

    Entropy ranges approximately from:
        0.0  -> all bytes identical
        3-5  -> normal text
        5-7  -> documents, PDFs
        7-8  -> compressed/encrypted/random data
    """

    @staticmethod
    def calculate_entropy(file_path):

        file_path = Path(file_path)

        # File doesn't exist
        if not file_path.exists():
            return None

        # Empty file
        if file_path.stat().st_size == 0:
            return None
        
        if file_path.stat().st_size < MIN_ENTROPY_FILE_SIZE:
            return None

        try:
            with open(file_path, "rb") as file:
                data = file.read()

        except (PermissionError, FileNotFoundError, OSError):
            return None

        # Count frequency of every possible byte (0-255)
        frequency = [0] * 256

        for byte in data:
            frequency[byte] += 1

        entropy = 0.0
        data_length = len(data)

        for count in frequency:

            if count == 0:
                continue

            probability = count / data_length

            entropy -= probability * math.log2(probability)

        return entropy

    @staticmethod
    def is_high_entropy(file_path, threshold):

        entropy = EntropyAnalyzer.calculate_entropy(file_path)

        if entropy is None:
            return False

        return entropy >= threshold