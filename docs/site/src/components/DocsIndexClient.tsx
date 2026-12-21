"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import {
  Box,
  Card,
  CardActionArea,
  CardContent,
  Chip,
  IconButton,
  InputAdornment,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import SearchIcon from "@mui/icons-material/Search";
import CloseIcon from "@mui/icons-material/Close";
import Footer from "./Footer";
import type { CategoryInfo, DocMeta } from "@lib/docs";

interface DocsIndexClientProps {
  docs: DocMeta[];
  categories: CategoryInfo[];
}

export default function DocsIndexClient({ docs, categories }: DocsIndexClientProps) {
  const [selectedCategory, setSelectedCategory] = useState<string>("all");
  const [query, setQuery] = useState("");

  const filteredDocs = useMemo(() => {
    const q = query.trim().toLowerCase();
    return docs.filter((doc) => {
      if (selectedCategory !== "all" && doc.category !== selectedCategory) return false;
      if (!q) return true;
      return (
        doc.title.toLowerCase().includes(q) ||
        doc.description.toLowerCase().includes(q) ||
        doc.tag.toLowerCase().includes(q) ||
        doc.categoryLabel.toLowerCase().includes(q) ||
        doc.slug.toLowerCase().includes(q)
      );
    });
  }, [docs, selectedCategory, query]);

  return (
    <div className="page-below-navbar flex flex-col">
      <Box
        component="main"
        id="main-content"
        sx={{
          flex: 1,
          width: "100%",
          maxWidth: 1080,
          mx: "auto",
          px: { xs: 2.5, sm: 3 },
          py: { xs: 5, sm: 6.5 },
        }}
      >
        <Typography
          component="h1"
          variant="h3"
          sx={{ fontWeight: 700, mb: 1.25, letterSpacing: "-0.02em" }}
        >
          文档目录
        </Typography>
        <Typography color="text.secondary" sx={{ mb: 3.5, maxWidth: 680, lineHeight: 1.65 }}>
          按「概览与入门」「配置手册」「协议与传输」「运维与参考」索引全部 {docs.length} 篇技术参考页面。
        </Typography>

        <Stack
          direction={{ xs: "column", md: "row" }}
          spacing={2}
          sx={{
            mb: 3.5,
            alignItems: { xs: "stretch", md: "center" },
            justifyContent: "space-between",
          }}
        >
          <Box sx={{ display: "flex", gap: 1, flexWrap: "wrap" }}>
            <Chip
              label={`全部 (${docs.length})`}
              clickable
              color={selectedCategory === "all" ? "primary" : "default"}
              variant={selectedCategory === "all" ? "filled" : "outlined"}
              onClick={() => setSelectedCategory("all")}
            />
            {categories.map((cat) => {
              const count = docs.filter((d) => d.category === cat.id).length;
              const active = selectedCategory === cat.id;
              return (
                <Chip
                  key={cat.id}
                  label={`${cat.label} (${count})`}
                  clickable
                  color={active ? "primary" : "default"}
                  variant={active ? "filled" : "outlined"}
                  onClick={() => setSelectedCategory(cat.id)}
                />
              );
            })}
          </Box>

          <TextField
            size="small"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索标题、路径或关键词..."
            aria-label="搜索文档"
            sx={{ minWidth: { xs: "100%", md: 260 } }}
            slotProps={{
              input: {
                startAdornment: (
                  <InputAdornment position="start">
                    <SearchIcon fontSize="small" color="action" />
                  </InputAdornment>
                ),
                endAdornment: query ? (
                  <InputAdornment position="end">
                    <IconButton
                      size="small"
                      aria-label="清空搜索"
                      onClick={() => setQuery("")}
                      edge="end"
                    >
                      <CloseIcon fontSize="small" />
                    </IconButton>
                  </InputAdornment>
                ) : undefined,
              },
            }}
          />
        </Stack>

        {filteredDocs.length === 0 ? (
          <Card variant="outlined" sx={{ borderRadius: 3, bgcolor: "background.paper" }}>
            <CardContent sx={{ p: 4, textAlign: "center" }}>
              <Typography color="text.secondary">
                没有找到与「{query}」匹配的文档。
              </Typography>
            </CardContent>
          </Card>
        ) : (
          <Box
            sx={{
              display: "grid",
              gridTemplateColumns: { xs: "1fr", md: "repeat(2, 1fr)" },
              gap: 2,
            }}
          >
            {filteredDocs.map((entry) => (
              <Card
                key={entry.slug}
                variant="outlined"
                sx={{
                  borderRadius: 3,
                  bgcolor: "background.paper",
                  transition: "border-color 180ms ease, transform 180ms ease",
                  "&:hover": {
                    borderColor: "primary.main",
                    transform: "translateY(-1px)",
                  },
                }}
              >
                <CardActionArea
                  component={Link}
                  href={`/docs/${entry.slug}/`}
                  sx={{ height: "100%", alignItems: "flex-start" }}
                >
                  <CardContent sx={{ p: 2.75, width: "100%" }}>
                    <Stack
                      direction="row"
                      spacing={1}
                      sx={{ mb: 1.25, flexWrap: "wrap", gap: 0.75, alignItems: "center" }}
                    >
                      <Chip size="small" label={entry.categoryLabel} variant="outlined" />
                      <Chip size="small" label={entry.tag} color="primary" variant="outlined" />
                    </Stack>
                    <Typography
                      variant="h6"
                      component="h2"
                      sx={{ fontWeight: 700, mb: 0.75, color: "text.primary", fontSize: "1.08rem" }}
                    >
                      {entry.title}
                    </Typography>
                    <Typography variant="body2" color="text.secondary" sx={{ lineHeight: 1.65 }}>
                      {entry.description}
                    </Typography>
                  </CardContent>
                </CardActionArea>
              </Card>
            ))}
          </Box>
        )}
      </Box>
      <Footer />
    </div>
  );
}
