import tempfile
import unittest
from pathlib import Path
from struct import pack_into

from evaluation.lab_fat import read_lab_boot_efi


class LabFatTests(unittest.TestCase):
    SECTOR = 512
    FAT_SECTORS = 6
    ROOT = (1 + 2 * FAT_SECTORS) * SECTOR
    DATA = ROOT + 512 * 32
    CLUSTER = 16 * SECTOR

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="bootpolicy fat test ")
        self.addCleanup(temp.cleanup)
        self.disk = Path(temp.name) / "boot disk.img"
        self.image = bytearray(32768 * self.SECTOR)

        pack_into("<HBHBHHBH", self.image, 11, self.SECTOR, 16, 1, 2, 512, 32768, 0xF8, self.FAT_SECTORS)
        self.image[510:512] = b"\x55\xaa"
        for start in self.fat_offsets():
            self.image[start:start + 3] = b"\xf8\xff\xff"

        self.entry(self.ROOT, b"EFI        ", 2, directory=True)
        self.entry(self.cluster_offset(2), b"BOOT       ", 3, directory=True)
        self.file_entry = self.cluster_offset(3)
        self.efi = b"A" * self.CLUSTER + b"B" * self.CLUSTER + b"C" * 13
        self.entry(self.file_entry, b"BOOTX64 EFI", 5, size=len(self.efi))
        for cluster, next_cluster in ((2, 0xFFF), (3, 0xFFF), (5, 8), (8, 4), (4, 0xFF8)):
            self.link(cluster, next_cluster)
        for index, cluster in enumerate((5, 8, 4)):
            offset = self.cluster_offset(cluster)
            part = self.efi[index * self.CLUSTER:(index + 1) * self.CLUSTER]
            self.image[offset:offset + self.CLUSTER] = part.ljust(self.CLUSTER, b"!")

    def cluster_offset(self, cluster):
        return self.DATA + (cluster - 2) * self.CLUSTER

    def fat_offsets(self):
        return (self.SECTOR, (1 + self.FAT_SECTORS) * self.SECTOR)

    def link(self, cluster, next_cluster):
        for start in self.fat_offsets():
            offset = start + cluster * 3 // 2
            current = int.from_bytes(self.image[offset:offset + 2], "little")
            if cluster % 2:
                updated = (current & 0x000F) | (next_cluster << 4)
            else:
                updated = (current & 0xF000) | next_cluster
            pack_into("<H", self.image, offset, updated)

    def entry(self, offset, name, first, *, size=0, directory=False):
        self.image[offset:offset + 11] = name
        self.image[offset + 11] = 0x10 if directory else 0x20
        pack_into("<HI", self.image, offset + 26, first, size)

    def extract(self, expected_size=None):
        self.disk.write_bytes(self.image)
        length = len(self.efi) if expected_size is None else expected_size
        return read_lab_boot_efi(self.disk, expected_size=length)

    def test_reads_fragmented_chain_at_fixed_path_and_ignores_cluster_padding(self):
        self.assertEqual(self.efi, self.extract())

    def test_requires_exact_disk_length(self):
        for change in (-1, 1):
            with self.subTest(change=change):
                with self.disk.open("wb") as output:
                    output.truncate(len(self.image) + change)
                with self.assertRaisesRegex(ValueError, "expected exactly 16777216 bytes"):
                    read_lab_boot_efi(self.disk, expected_size=len(self.efi))

    def test_rejects_partition_geometry_and_non_fat12_cluster_count(self):
        pack_into("<I", self.image, 28, 1)
        with self.assertRaisesRegex(ValueError, "raw, unpartitioned"):
            self.extract()
        pack_into("<I", self.image, 28, 0)
        self.image[13] = 4
        with self.assertRaisesRegex(ValueError, "FAT12 cluster bounds"):
            self.extract()

    def test_rejects_disagreeing_fat_copies(self):
        self.image[self.fat_offsets()[1] + 30] = 1
        with self.assertRaisesRegex(ValueError, "FAT copies disagree"):
            self.extract()

    def test_requires_unique_canonical_path_entries(self):
        self.image[self.file_entry] = 0xE5
        with self.assertRaisesRegex(ValueError, r"EFI/BOOT/BOOTX64\.EFI is missing"):
            self.extract()
        self.entry(self.file_entry, b"BOOTX64 EFI", 5, size=len(self.efi))
        self.entry(self.file_entry + 32, b"bootx64 efi", 5, size=len(self.efi))
        with self.assertRaisesRegex(ValueError, "ambiguous or noncanonical"):
            self.extract()
        self.image[self.file_entry + 32 + 11] = 0x0F
        with self.assertRaisesRegex(ValueError, "long filenames are unsupported"):
            self.extract()

    def test_rejects_wrong_entry_kind_or_size(self):
        self.image[self.file_entry + 11] = 0x10
        with self.assertRaisesRegex(ValueError, "invalid directory entry"):
            self.extract()
        self.image[self.file_entry + 11] = 0x20
        with self.assertRaisesRegex(ValueError, "bytes, expected"):
            self.extract(expected_size=len(self.efi) + 1)

    def test_rejects_cycle_and_a_cluster_shared_with_a_directory(self):
        for next_cluster in (5, 3):
            with self.subTest(next_cluster=next_cluster):
                self.link(4, next_cluster)
                with self.assertRaisesRegex(ValueError, "loop or shared cluster"):
                    self.extract()

    def test_rejects_free_reserved_bad_and_out_of_range_links(self):
        for next_cluster in (0, 1, 2047, 0xFF0, 0xFF7):
            with self.subTest(next_cluster=next_cluster):
                self.link(4, next_cluster)
                with self.assertRaisesRegex(ValueError, "invalid cluster"):
                    self.extract()

    def test_requires_chain_length_to_agree_with_file_size(self):
        self.link(8, 0xFFF)
        with self.assertRaisesRegex(ValueError, "cluster chain has 2 clusters, expected 3"):
            self.extract()
        self.link(8, 4)
        self.link(4, 9)
        self.link(9, 0xFFF)
        with self.assertRaisesRegex(ValueError, "cluster chain has 4 clusters, expected 3"):
            self.extract()
