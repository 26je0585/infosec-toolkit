
from __future__ import annotations

from pathlib import Path
import struct

import numpy as np
from PIL import Image, UnidentifiedImageError
from PIL.PngImagePlugin import PngInfo

from .image_capacity import ImageCapacityAnalyzer
from .payload_codec import PayloadCodec
from .payload_crypto import PayloadCrypto, PasswordRequiredError
from .safe_io import exclusive_binary_file


class ImagePayloadProcessor:
    """Embed and recover payloads in PNG/BMP RGB least-significant bits."""

    SUPPORTED_FORMATS = {"png", "bmp"}
    MAX_IMAGE_PIXELS = ImageCapacityAnalyzer.MAX_IMAGE_PIXELS
    IMAGE_V4_BOOTSTRAP_MAGIC = b"\x9d\xa7\x01\xe4\xd6\x82\xb5\x3c"
    IMAGE_V4_BOOTSTRAP = struct.Struct(">8sI16s12s")

    @classmethod
    def locate_protected_payload(cls, rgb_values: np.ndarray) -> dict[str, int] | None:
        """Recognise a version 4 locator. Nothing is decrypted or authenticated."""
        size = cls.IMAGE_V4_BOOTSTRAP.size
        if rgb_values.size < size * 8:
            return None
        preamble = cls._read_lsb_bytes(rgb_values, size)
        if not preamble.startswith(cls.IMAGE_V4_BOOTSTRAP_MAGIC):
            return None
        ciphertext_size = cls.IMAGE_V4_BOOTSTRAP.unpack(preamble)[1]
        outer = PayloadCodec.HEADER.size + len(PayloadCrypto.WRAPPED_FILENAME.encode("utf-8"))
        if not PayloadCrypto.TAG_SIZE <= ciphertext_size <= PayloadCrypto.MAX_PLAINTEXT_SIZE + PayloadCrypto.TAG_SIZE:
            return None
        if (outer + ciphertext_size) * 8 > rgb_values.size - size * 8:
            return None
        return {"version": PayloadCrypto.IMAGE_VERSION, "declared_ciphertext_bytes": ciphertext_size}

    @classmethod
    def _load_pixels(
        cls,
        image_path: Path,
    ) -> tuple[str, np.ndarray, np.ndarray]:

        if not image_path.exists():
            raise FileNotFoundError(
                f"Image file not found: {image_path}"
            )

        if not image_path.is_file():
            raise ValueError(
                "The supplied image path is not a file."
            )

        try:
            with Image.open(image_path) as image:

                image_format = (image.format or "").lower()

                if image_format not in cls.SUPPORTED_FORMATS:
                    raise ValueError(
                        "Image payload processing supports PNG and BMP only."
                    )

                width, height = image.size

                if width <= 0 or height <= 0:
                    raise ValueError(
                        "Image dimensions must be greater than zero."
                    )

                if width * height > cls.MAX_IMAGE_PIXELS:
                    raise ValueError(
                        f"Image exceeds the {cls.MAX_IMAGE_PIXELS} pixel limit."
                    )

                if image_format == "bmp":
                    with image_path.open("rb") as raw_stream:
                        bmp_header = raw_stream.read(54)
                    bits_per_pixel = int.from_bytes(bmp_header[28:30], "little") if len(bmp_header) >= 30 else 0
                    if bits_per_pixel != 24 or image.mode != "RGB":
                        raise ValueError(
                            "BMP payload embedding supports 24-bit RGB carriers only. "
                            "Palette, grayscale and 32-bit BMP files are rejected to avoid changing their colour or alpha representation."
                        )
                if image_format == "png":
                    if int(getattr(image, "n_frames", 1)) > 1:
                        raise ValueError(
                            "Multi-frame APNG carriers are not supported for embedding; use a single-frame PNG."
                        )
                    with image_path.open("rb") as raw_stream:
                        raw_header = raw_stream.read(29)
                    if len(raw_header) >= 25 and raw_header[24] == 16:
                        raise ValueError(
                            "16-bit PNG carriers are not supported for embedding; use an 8-bit PNG to avoid precision loss."
                        )
                image.load()

                preserve_alpha = image_format == "png" and (
                    "A" in image.getbands()
                    or "transparency" in image.info
                )

                working_image = image.convert(
                    "RGBA" if preserve_alpha else "RGB"
                )

                pixels = np.asarray(
                    working_image,
                    dtype=np.uint8,
                ).copy()

        except UnidentifiedImageError as error:
            raise ValueError(
                "The file is not a valid readable image."
            ) from error

        except (OSError, Image.DecompressionBombError) as error:
            raise ValueError(
                f"Could not safely read image: {error}"
            ) from error

        rgb_values = pixels[:, :, :3].reshape(-1).copy()

        return image_format, pixels, rgb_values

    @staticmethod
    def _bytes_to_bits(data: bytes) -> np.ndarray:
        """Convert bytes into bits, most-significant bit first."""

        return np.unpackbits(
            np.frombuffer(data, dtype=np.uint8),
            bitorder="big",
        )

    @staticmethod
    def _read_lsb_bytes(
        rgb_values: np.ndarray,
        byte_count: int,
        start_bit: int = 0,
    ) -> bytes:

        required_bits = byte_count * 8
        end_bit = start_bit + required_bits

        if start_bit < 0 or end_bit > rgb_values.size:
            raise ValueError(
                "Carrier image is too small to contain the requested data."
            )

        bits = np.bitwise_and(
            rgb_values[start_bit:end_bit],
            1,
        ).astype(np.uint8)

        return np.packbits(
            bits,
            bitorder="big",
        ).tobytes()

    @staticmethod
    def _read_permuted_bytes(
        rgb_values: np.ndarray,
        byte_count: int,
        start_bit: int,
        key: bytes,
        version: int,
    ) -> bytes:
        """Read encrypted bytes from reproducible keyed positions in batches."""
        available_channels = rgb_values.size - start_bit
        block_count = available_channels // 8
        if byte_count > block_count:
            raise ValueError("Carrier image is too small to contain the encrypted payload.")
        indices = PayloadCrypto.position_indices(byte_count, block_count, key, version)
        channel_blocks = rgb_values[start_bit:start_bit + block_count * 8].reshape(block_count, 8)
        bits = (channel_blocks[indices] & 1).astype(np.uint8).reshape(-1)
        return np.packbits(bits, bitorder="big").tobytes()

    @classmethod
    def embed(
        cls,
        carrier_path: Path,
        payload_path: Path,
        output_path: Path,
        placement_password: str | None = None,
    ) -> Path:
        """Embed a package in an image, optionally using keyed placement."""

        carrier_path = Path(carrier_path)
        payload_path = Path(payload_path)
        output_path = Path(output_path)

        if not payload_path.exists() or not payload_path.is_file():
            raise FileNotFoundError(
                f"Payload file not found: {payload_path}"
            )

        image_format, pixels, rgb_values = cls._load_pixels(
            carrier_path
        )

        expected_suffix = f".{image_format}"

        if output_path.suffix.lower() != expected_suffix:
            raise ValueError(
                f"Output filename must use the {expected_suffix} extension."
            )

        if output_path.resolve() == carrier_path.resolve():
            raise ValueError(
                "Output image must not overwrite the original carrier."
            )

        if output_path.resolve() == payload_path.resolve():
            raise ValueError(
                "Output image must not overwrite the original payload."
            )

        if output_path.exists():
            raise FileExistsError(
                f"Output file already exists: {output_path}"
            )

        payload_size = payload_path.stat().st_size

        package_size = PayloadCodec.required_size(
            payload_path.name,
            payload_size,
        )

        available_capacity_bytes = rgb_values.size // 8

        if package_size > available_capacity_bytes:
            raise ValueError(
                f"Insufficient image capacity. Package requires "
                f"{package_size} bytes; image capacity is "
                f"{available_capacity_bytes} bytes."
            )

        payload_bytes = payload_path.read_bytes()

        package = PayloadCodec.encode(
            payload_path.name,
            payload_bytes,
        )

        if placement_password is None:
            # Legacy unencrypted format: sequential RGB LSB embedding.
            bits = cls._bytes_to_bits(package)

            if bits.size > rgb_values.size:
                raise ValueError(
                    "Insufficient image capacity for the payload package."
                )

            rgb_values[:bits.size] = (
                (rgb_values[:bits.size] & 0xFE) | bits
            )

        else:
            # Password-protected format: store the package prefix
            # sequentially and distribute the encrypted body using
            # password-derived pseudorandom positions.

            if payload_path.name != PayloadCrypto.WRAPPED_FILENAME:
                raise ValueError(
                    "Password-based image placement requires an "
                    "encrypted toolkit payload."
                )

            envelope_info = PayloadCrypto.inspect_envelope(
                payload_bytes
            )

            encoded_filename = PayloadCodec._validate_filename(
                payload_path.name
            )

            if envelope_info["version"] == PayloadCrypto.IMAGE_VERSION:
                # Version 4 replaces the visible sequential payload/encryption
                # headers with a compact locator. The outer package prefix and
                # encrypted body are then spread over individual channel LSBs.
                outer_prefix_size = PayloadCodec.HEADER.size + len(encoded_filename)
                encrypted_body = payload_bytes[PayloadCrypto.BOOTSTRAP_SIZE:]
                preamble = cls.IMAGE_V4_BOOTSTRAP.pack(
                    cls.IMAGE_V4_BOOTSTRAP_MAGIC,
                    envelope_info["ciphertext_size"],
                    envelope_info["salt"],
                    envelope_info["nonce"],
                )
                hidden_bytes = package[:outer_prefix_size] + encrypted_body
                preamble_bits = cls._bytes_to_bits(preamble)
                hidden_bits = cls._bytes_to_bits(hidden_bytes)
                available_channels = rgb_values.size - preamble_bits.size
                if hidden_bits.size > available_channels:
                    raise ValueError(
                        "Insufficient image capacity for version 4 individual-channel placement."
                    )
                rgb_values[:preamble_bits.size] = (
                    (rgb_values[:preamble_bits.size] & 0xFE) | preamble_bits
                )
                placement_key = PayloadCrypto.derive_position_key(
                    placement_password,
                    envelope_info["salt"],
                    PayloadCrypto.IMAGE_VERSION,
                )
                positions = PayloadCrypto.csprng_sample_channel_positions(
                    hidden_bits.size,
                    available_channels,
                    placement_key,
                )
                rgb_values[preamble_bits.size + positions] = (
                    (rgb_values[preamble_bits.size + positions] & 0xFE) | hidden_bits
                )
            else:
                # Versions 1-3 retain their original sequential bootstrap and
                # keyed 8-channel-block placement for backward compatibility.
                prefix_size = (
                    PayloadCodec.HEADER.size
                    + len(encoded_filename)
                    + PayloadCrypto.BOOTSTRAP_SIZE
                )

                if prefix_size > len(package):
                    raise ValueError("Encrypted image payload header is incomplete.")

                prefix = package[:prefix_size]
                encrypted_body = package[prefix_size:]
                prefix_bits = cls._bytes_to_bits(prefix)
                body_bits = cls._bytes_to_bits(encrypted_body)
                available_channels = rgb_values.size - prefix_bits.size
                block_count = available_channels // 8

                if encrypted_body and len(encrypted_body) > block_count:
                    raise ValueError("Insufficient image capacity for pseudorandom encrypted payload placement.")

                rgb_values[:prefix_bits.size] = (
                    (rgb_values[:prefix_bits.size] & 0xFE) | prefix_bits
                )

                if encrypted_body:
                    placement_key = PayloadCrypto.derive_position_key(
                        placement_password,
                        envelope_info["salt"],
                        envelope_info["version"],
                    )
                    grouped_bits = body_bits.reshape(-1, 8)
                    indices = PayloadCrypto.position_indices(
                        len(encrypted_body), block_count, placement_key,
                        envelope_info["version"],
                    )
                    channel_blocks = rgb_values[prefix_bits.size:prefix_bits.size + block_count * 8].reshape(block_count, 8)
                    selected_blocks = channel_blocks[indices]
                    selected_blocks = (selected_blocks & 0xFE) | grouped_bits
                    channel_blocks[indices] = selected_blocks

        pixels[:, :, :3] = rgb_values.reshape(
            pixels.shape[0],
            pixels.shape[1],
            3,
        )

        output_path.parent.mkdir(parents=True, exist_ok=True)
        cls._save_preserving_metadata(carrier_path, pixels, output_path, image_format)
        return output_path

    @staticmethod
    def _save_preserving_metadata(
        carrier_path: Path,
        pixels: np.ndarray,
        output_path: Path,
        image_format: str,
    ) -> None:
        """Save a new carrier while retaining metadata that Pillow can preserve."""
        kwargs: dict[str, object] = {}
        with Image.open(carrier_path) as source:
            if image_format == "png":
                pnginfo = PngInfo()
                for key, value in source.info.items():
                    # tRNS is expanded into the RGBA pixel array by _load_pixels.
                    # It must not be passed again when saving the converted image.
                    if key == "transparency":
                        continue
                    if isinstance(key, str) and isinstance(value, (str, int, float, bool)):
                        pnginfo.add_text(key, str(value))
                if getattr(pnginfo, "chunks", None):
                    kwargs["pnginfo"] = pnginfo
                for key in ("icc_profile", "exif", "dpi", "gamma", "srgb", "chromaticity"):
                    value = source.info.get(key)
                    if value is not None:
                        kwargs[key] = value
            elif image_format == "bmp":
                dpi = source.info.get("dpi")
                if dpi is not None:
                    kwargs["dpi"] = dpi
        image = Image.fromarray(pixels)
        with exclusive_binary_file(output_path) as output_file:
            image.save(output_file, format=image_format.upper(), **kwargs)

    @classmethod
    def extract(
        cls,
        carrier_path: Path,
        output_dir: Path,
        placement_password: str | None = None,
    ) -> Path:
        """Recover a payload, using its password for encrypted placement."""

        carrier_path = Path(carrier_path)
        output_dir = Path(output_dir)

        _, _, rgb_values = cls._load_pixels(carrier_path)

        preamble_size = cls.IMAGE_V4_BOOTSTRAP.size
        if rgb_values.size >= preamble_size * 8:
            image_preamble = cls._read_lsb_bytes(rgb_values, preamble_size)
        else:
            image_preamble = b""

        if image_preamble.startswith(cls.IMAGE_V4_BOOTSTRAP_MAGIC):
            if placement_password is None:
                raise PasswordRequiredError("This image contains a password-protected version 4 payload.")
            try:
                _magic, ciphertext_size, salt, nonce = cls.IMAGE_V4_BOOTSTRAP.unpack(image_preamble)
            except struct.error:
                raise ValueError("Version 4 image payload bootstrap is incomplete.") from None
            if ciphertext_size < PayloadCrypto.TAG_SIZE or ciphertext_size > PayloadCrypto.MAX_PLAINTEXT_SIZE + PayloadCrypto.TAG_SIZE:
                raise ValueError("Version 4 encrypted payload length is invalid.")
            wrapper_filename = PayloadCrypto.WRAPPED_FILENAME.encode("utf-8")
            outer_prefix_size = PayloadCodec.HEADER.size + len(wrapper_filename)
            hidden_size = outer_prefix_size + ciphertext_size
            preamble_bits = preamble_size * 8
            available_channels = rgb_values.size - preamble_bits
            required_bits = hidden_size * 8
            if required_bits > available_channels:
                raise ValueError("Image is too small for the declared version 4 payload.")
            position_key = PayloadCrypto.derive_position_key(
                placement_password, salt, PayloadCrypto.IMAGE_VERSION
            )
            # The sampler is prefix-stable, so authenticate the small wrapper
            # header first. A forged length is rejected before any large
            # position table or buffer is allocated.
            head_positions = PayloadCrypto.csprng_sample_channel_positions(
                outer_prefix_size * 8, available_channels, position_key
            )
            head = np.packbits((rgb_values[preamble_bits + head_positions] & 1).astype(np.uint8)).tobytes()
            try:
                head_info = PayloadCodec.inspect_header(head[:PayloadCodec.HEADER.size])
                if (
                    head[PayloadCodec.HEADER.size:] != wrapper_filename
                    or head_info["payload_size"] != PayloadCrypto.BOOTSTRAP_SIZE + ciphertext_size
                ):
                    raise ValueError("Wrapper mismatch.")
            except ValueError:
                raise ValueError("Password is incorrect or image data was modified.") from None
            positions = PayloadCrypto.csprng_sample_channel_positions(
                required_bits, available_channels, position_key
            )
            hidden_bits = (rgb_values[preamble_bits + positions] & 1).astype(np.uint8)
            hidden_bytes = np.packbits(hidden_bits, bitorder="big").tobytes()
            outer_prefix = hidden_bytes[:outer_prefix_size]
            encrypted_body = hidden_bytes[outer_prefix_size:]
            try:
                header_info = PayloadCodec.inspect_header(outer_prefix[:PayloadCodec.HEADER.size])
                filename_bytes = outer_prefix[PayloadCodec.HEADER.size:]
                if filename_bytes != wrapper_filename:
                    raise ValueError("Encrypted wrapper filename did not match.")
                if header_info["payload_size"] != PayloadCrypto.BOOTSTRAP_SIZE + ciphertext_size:
                    raise ValueError("Encrypted payload length did not match its package header.")
                encrypted_header = PayloadCrypto.HEADER.pack(
                    PayloadCrypto.MAGIC,
                    PayloadCrypto.IMAGE_VERSION,
                    ciphertext_size,
                    PayloadCrypto.MEMORY_COST_KIB,
                    PayloadCrypto.ITERATIONS,
                    PayloadCrypto.LANES,
                    0,
                )
                encrypted_envelope = encrypted_header + salt + nonce + encrypted_body
                package = outer_prefix + encrypted_envelope
                recovered = PayloadCodec.decode(package)
            except ValueError:
                raise ValueError("Password is incorrect or image data was modified.") from None

            output_dir.mkdir(parents=True, exist_ok=True)
            output_path = output_dir / recovered["filename"]
            if output_path.resolve().parent != output_dir.resolve():
                raise ValueError("Recovered filename is not a safe output filename.")
            if output_path.exists():
                raise FileExistsError(f"Recovered file already exists: {output_path}")
            with exclusive_binary_file(output_path) as output_file:
                output_file.write(recovered["payload"])
            return output_path

        header_size = PayloadCodec.HEADER.size

        header = cls._read_lsb_bytes(
            rgb_values,
            header_size,
        )

        # Check the magic identifier first. This preserves the original
        # error message for ordinary images without an embedded package.
        if header[:len(PayloadCodec.MAGIC)] != PayloadCodec.MAGIC:
            raise ValueError(
                "No supported payload package was found in this image."
            )

        header_info = PayloadCodec.inspect_header(header)

        filename_size = header_info["filename_size"]
        payload_size = header_info["payload_size"]
        package_size = header_info["package_size"]

        filename_bytes = cls._read_lsb_bytes(
            rgb_values,
            filename_size,
            start_bit=header_size * 8,
        )

        try:
            embedded_filename = filename_bytes.decode("utf-8")

        except UnicodeDecodeError as error:
            raise ValueError(
                "Embedded payload filename is not valid UTF-8."
            ) from error

        PayloadCodec._validate_filename(embedded_filename)

        payload_start_bit = (
            header_size + filename_size
        ) * 8

        is_encrypted_wrapper = False

        if (
            embedded_filename == PayloadCrypto.WRAPPED_FILENAME
            and payload_size >= len(PayloadCrypto.MAGIC)
        ):
            first_payload_bytes = cls._read_lsb_bytes(
                rgb_values,
                len(PayloadCrypto.MAGIC),
                start_bit=payload_start_bit,
            )

            is_encrypted_wrapper = (
                first_payload_bytes == PayloadCrypto.MAGIC
            )

        if is_encrypted_wrapper:

            if payload_size < PayloadCrypto.BOOTSTRAP_SIZE:
                raise ValueError(
                    "Encrypted image payload header is incomplete."
                )

            bootstrap = cls._read_lsb_bytes(
                rgb_values,
                PayloadCrypto.BOOTSTRAP_SIZE,
                start_bit=payload_start_bit,
            )

            encrypted_header = bootstrap[:PayloadCrypto.HEADER.size]

            encrypted_info = PayloadCrypto.inspect_header(
                encrypted_header
            )

            if payload_size != encrypted_info["total_size"]:
                raise ValueError(
                    "Encrypted payload length does not match its header."
                )

            if placement_password is None:
                raise PasswordRequiredError(
                    "This image contains a password-protected payload."
                )

            prefix_size = (
                header_size
                + filename_size
                + PayloadCrypto.BOOTSTRAP_SIZE
            )

            prefix = cls._read_lsb_bytes(
                rgb_values,
                prefix_size,
            )

            body_size = encrypted_info["ciphertext_size"]
            prefix_bits = prefix_size * 8

            available_channels = rgb_values.size - prefix_bits
            block_count = available_channels // 8

            if body_size > block_count:
                raise ValueError(
                    "Encrypted payload exceeds the available image capacity."
                )

            salt_start = PayloadCrypto.HEADER.size
            salt_end = salt_start + PayloadCrypto.SALT_SIZE

            salt = bootstrap[salt_start:salt_end]

            placement_key = PayloadCrypto.derive_position_key(
                placement_password,
                salt,
                encrypted_info["version"],
            )

            encrypted_body = cls._read_permuted_bytes(
                rgb_values,
                body_size,
                prefix_bits,
                placement_key,
                encrypted_info["version"],
            )

            package = prefix + encrypted_body

            try:
                recovered = PayloadCodec.decode(package)

            except ValueError:
                raise ValueError(
                    "Password is incorrect or image data was modified."
                ) from None

        else:
            # Old unencrypted sequential packages remain supported.
            package = cls._read_lsb_bytes(
                rgb_values,
                package_size,
            )

            recovered = PayloadCodec.decode(package)

        output_dir.mkdir(
            parents=True,
            exist_ok=True,
        )

        output_path = output_dir / recovered["filename"]

        if output_path.resolve().parent != output_dir.resolve():
            raise ValueError(
                "Recovered filename is not a safe output filename."
            )

        if output_path.exists():
            raise FileExistsError(
                f"Recovered file already exists: {output_path}"
            )

        with exclusive_binary_file(output_path) as output_file:
            output_file.write(recovered["payload"])

        return output_path
